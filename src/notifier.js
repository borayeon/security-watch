import nodemailer from "nodemailer";
import { computeSeverity, severityLabel } from "./severity.js";
import { getCveScores } from "./db.js";
import { mailConfig, mailConfigured } from "./settings.js";
import { getSystems } from "./systems.js";
import { impactVerdict, autoTargetVersion } from "./versions.js";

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
    text: "Security Watch 메일 설정이 정상입니다. 관련 KISA 공지 알림이 이 주소로 발송됩니다." });
  return true;
}

const MAX_LINES = 30; // 시스템이 많아도 메일이 너무 길지 않게
// 알림 메일의 제목과 본문. 등록한 시스템마다 공지의 버전 표와 비교한 결과를 적음
export function composeAlert(post, systems, scores = new Map()) {
  const names = new Set((post.matches || []).map(m => String(m.name).toLowerCase()));
  const need = [], check = [], safe = [];
  for (const s of systems) for (const t of s.techs || []) {
    if (!names.has(String(t.name).toLowerCase())) continue;
    const v = impactVerdict(t, post);
    const who = `- ${s.name} / ${t.name}`;
    const now = t.currentVersion || "버전 미입력";
    if (v.verdict === "vulnerable") {
      const ver = autoTargetVersion(t, [post])?.ver;
      need.push({ name: t.name, ver, line: `${who}: ${now} → ${ver ? `${ver} 이상` : v.fixed || "원문 확인"}` });
    } else if (v.verdict === "safe") safe.push(`${who}: ${now}`);
    else check.push(`${who}: ${now}\n  ${v.reason}`);
  }
  const sev = computeSeverity(post, scores);
  const label = sev.severity ? severityLabel(sev.severity) : "";
  const sevText = label ? `${label}${sev.score ? ` (CVSS ${sev.score})` : " (공지 내용으로 추정)"}` : "아직 공개된 점수가 없음";
  const tag = sev.severity === "critical" || sev.severity === "high" ? `[${label}] ` : "";
  const head = need.length ? `업데이트 필요: ${need[0].name}${need[0].ver ? ` ${need[0].ver}` : ""}${need.length > 1 ? ` 외 ${need.length - 1}건` : ""}`
    : check.length || !safe.length ? "확인 필요" : "해당 없음";
  const section = (title, list) => (list.length
    ? [`■ ${title} ${list.length}건`, ...list.slice(0, MAX_LINES), ...(list.length > MAX_LINES ? [`- 외 ${list.length - MAX_LINES}건`] : []), ""] : []);
  return {
    subject: `[Security Watch] ${tag}${head} - ${post.title}`,
    text: [
      ...section("업데이트 필요", need.map(x => x.line)),
      ...section("직접 확인 필요", check),
      ...section("해당 없음", safe),
      `공지: ${post.title}`,
      `게시일: ${String(post.publishedAt || "").slice(0, 10) || "확인 필요"}`,
      `심각도: ${sevText}`,
      `원문: ${post.link || ""}`,
      "",
      "공지의 버전 표와 등록한 버전을 비교한 결과입니다. 업데이트하기 전에 원문을 확인해 주세요."
    ].join("\n")
  };
}

export async function sendAlert(post) {
  await transport().sendMail({ from: sender(), to: recipients(), ...composeAlert(post, getSystems(), getCveScores(post.cves || [])) });
  console.log(`[MAIL] 발송 완료: ${post.title}`);
}
