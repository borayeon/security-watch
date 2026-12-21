import nodemailer from "nodemailer";
import { computeSeverity, severityLabel } from "./severity.js";
import { getCveScores } from "./db.js";
import { mailConfig, mailConfigured, isMailSender } from "./settings.js";

// 공용 폴더 모드에서는 '메일 담당 PC'로 지정된 PC만 알림 메일을 보냄 (테스트 메일은 어느 PC든 가능)
function configured() { return mailConfigured() && isMailSender(); }
function transport() {
  const c = mailConfig();
  if (c.passError) throw new Error(c.passError);
  return nodemailer.createTransport({ host: c.host, port: c.port, secure: c.secure, auth: c.user ? { user: c.user, pass: c.pass } : undefined });
}
const recipients = () => mailConfig().to.split(",").map(x => x.trim()).filter(Boolean);
const sender = () => mailConfig().from;

export async function sendTestMail() {
  if (!mailConfigured()) throw new Error("SMTP 서버, 보내는 사람, 받는 사람을 먼저 입력해 주세요.");
  await transport().sendMail({ from: sender(), to: recipients(), subject: "[Security Watch] 테스트 메일",
    text: "Security Watch 메일 설정이 정상입니다. 관련 KISA 공지와 조치 기한 알림이 이 주소로 발송됩니다." });
  return true;
}

export async function sendAlert(post) {
  if (!configured()) {
    if (mailConfigured()) console.log("[MAIL] 이 PC는 메일 담당 PC가 아니라 발송 생략 (담당 PC가 보냄)");
    else console.log("[MAIL] SMTP 미설정: 이메일 발송 생략 (대시보드에는 저장됨)");
    return false;
  }
  const transporter = transport();

  // 메일 발송 시점의 심각도 (NVD 점수가 캐시에 있으면 사용, 없으면 KISA 본문 CVSS 또는 키워드 추정)
  const sev = computeSeverity(post, getCveScores(post.cves || []));
  const sevText = sev.severity
    ? `${severityLabel(sev.severity)}${sev.score ? ` (CVSS ${sev.score})` : ""}${sev.source === "keyword" ? " - 추정" : ""}`
    : "미분류";
  const subjectTag = sev.severity === "critical" || sev.severity === "high" ? `[${severityLabel(sev.severity)}] ` : "";

  const techText = post.matches.map(t =>
    `- ${t.name}${t.version ? ` (등록 버전: ${t.version})` : ""}${t.environment ? ` / ${t.environment}` : ""}`
  ).join("\n");

  await transporter.sendMail({
    from: sender(),
    to: recipients(),
    subject: `[Security Watch] ${subjectTag}KISA 관련 보안공지: ${post.title}`,
    text: [
      "KISA 보안공지에서 등록 기술과 일치하는 키워드가 발견되었습니다.",
      "",
      `제목: ${post.title}`,
      `게시일: ${post.publishedAt || "확인 필요"}`,
      `심각도: ${sevText}${sev.detail ? ` / 근거: ${sev.detail}` : ""}`,
      `관련 기술:\n${techText}`,
      "",
      "주의: 키워드 일치 결과이며 실제 취약 여부를 확정한 것이 아닙니다.",
      "영향 제품 및 버전 범위를 원문에서 확인해 주세요.",
      "",
      `원문: ${post.link || ""}`
    ].join("\n")
  });
  console.log(`[MAIL] 발송 완료: ${post.title}`);
  return true;
}

// 매일 아침 조치 기한 요약 메일 (기한 지남 + 곧 다가옴)
export async function sendDueDigest(items, day) {
  if (!configured() || !items.length) return false;
  const transporter = transport();
  const over = items.filter(i => i.overdue), soon = items.filter(i => !i.overdue);
  const line = (i) => `- [${severityLabel(i.severity) || "미분류"}] ${i.system} / ${i.tech}: ${i.action} (기한 ${i.dueAt}, 공지 ${i.posts}건)`;
  await transporter.sendMail({
    from: sender(),
    to: recipients(),
    subject: `[Security Watch] 조치 기한 알림 ${day}: 지연 ${over.length}건 · 임박 ${soon.length}건`,
    text: [
      `${day} 기준 조치 기한 현황입니다.`, "",
      over.length ? `■ 기한 지남 (${over.length}건)\n${over.map(line).join("\n")}` : "■ 기한 지난 항목 없음",
      "",
      soon.length ? `■ 2일 안에 기한 (${soon.length}건)\n${soon.map(line).join("\n")}` : "■ 곧 기한이 되는 항목 없음",
      "", "자세한 내용은 Security Watch 이슈 현황의 '오늘 할 일'에서 확인하세요."
    ].join("\n")
  });
  console.log(`[MAIL] 조치 기한 요약 발송: 지연 ${over.length}건, 임박 ${soon.length}건`);
  return true;
}
