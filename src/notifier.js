import nodemailer from "nodemailer";
import { computeSeverity, severityLabel } from "./severity.js";
import { getCveScores } from "./db.js";

// 웹훅 카드 왼쪽 색 (긴급/높음/중간/낮음, 미분류는 회색)
const SEVERITY_COLORS = { critical: 0xE74C3C, high: 0xE67E22, medium: 0xF1C40F, low: 0x3498DB };
const NO_SEVERITY_COLOR = 0x95A5A6;
const CAUTION = "키워드 일치 결과이며 실제 취약 여부를 확정한 것이 아닙니다.";

function mailConfigured() {
  return Boolean(process.env.SMTP_HOST && process.env.MAIL_TO && process.env.MAIL_FROM);
}

// WEBHOOK_URL: Discord/Slack 호환 수신 웹훅 주소 (쉼표로 여러 개)
function webhookUrls() {
  return String(process.env.WEBHOOK_URL || "").split(",").map(x => x.trim()).filter(Boolean);
}

export function alertConfigured() {
  return mailConfigured() || webhookUrls().length > 0;
}

// 발송 시점의 심각도 (NVD 점수가 캐시에 있으면 사용, 없으면 KISA 본문 CVSS 또는 키워드 추정)
function describe(post) {
  const sev = computeSeverity(post, getCveScores(post.cves || []));
  const sevText = sev.severity
    ? `${severityLabel(sev.severity)}${sev.score ? ` (CVSS ${sev.score})` : ""}${sev.source === "keyword" ? " - 추정" : ""}`
    : "미분류";
  const subjectTag = sev.severity === "critical" || sev.severity === "high" ? `[${severityLabel(sev.severity)}] ` : "";
  const techText = (post.matches || []).map(t =>
    `- ${t.name}${t.version ? ` (등록 버전: ${t.version})` : ""}${t.environment ? ` / ${t.environment}` : ""}`
  ).join("\n");
  return { sev, sevText, subjectTag, techText };
}

async function sendMail(post, d) {
  const port = Number(process.env.SMTP_PORT || 587);
  const transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port,
    secure: String(process.env.SMTP_SECURE).toLowerCase() === "true",
    auth: process.env.SMTP_USER ? {
      user: process.env.SMTP_USER,
      pass: process.env.SMTP_PASS
    } : undefined
  });

  await transporter.sendMail({
    from: process.env.MAIL_FROM,
    to: process.env.MAIL_TO.split(",").map(x => x.trim()).filter(Boolean),
    subject: `[Security Watch] ${d.subjectTag}KISA 관련 보안공지: ${post.title}`,
    text: [
      "KISA 보안공지에서 등록 기술과 일치하는 키워드가 발견되었습니다.",
      "",
      `제목: ${post.title}`,
      `게시일: ${post.publishedAt || "확인 필요"}`,
      `심각도: ${d.sevText}${d.sev.detail ? ` / 근거: ${d.sev.detail}` : ""}`,
      `관련 기술:\n${d.techText}`,
      "",
      `주의: ${CAUTION}`,
      "영향 제품 및 버전 범위를 원문에서 확인해 주세요.",
      "",
      `원문: ${post.link || ""}`
    ].join("\n")
  });
}

const clip = (text, max) => {
  const s = String(text || "").trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
};

function formatDate(value) {
  const date = new Date(value);
  if (!value || Number.isNaN(date.getTime())) return value || "확인 필요";
  return date.toLocaleString("ko-KR", { timeZone: "Asia/Seoul", dateStyle: "medium", timeStyle: "short" });
}

// Discord 웹훅 형식(embeds). Discord 형식을 받는 다른 메신저에도 그대로 보낼 수 있음
export function webhookPayload(post, d = describe(post)) {
  const fields = [
    { name: "심각도", value: clip(`${d.sevText}${d.sev.detail ? `\n근거: ${d.sev.detail}` : ""}`, 1024), inline: true },
    { name: "게시일", value: formatDate(post.publishedAt), inline: true },
    { name: "관련 기술", value: clip(d.techText || "-", 1024) }
  ];
  const cves = [...new Set(post.cves || [])];
  if (cves.length) {
    fields.push({ name: "CVE", value: clip(cves.slice(0, 15).join(", ") + (cves.length > 15 ? ` 외 ${cves.length - 15}건` : ""), 1024) });
  }
  return {
    username: process.env.WEBHOOK_USERNAME || "Security Watch",
    embeds: [{
      title: clip(`${d.subjectTag}${post.title}`, 256),
      url: /^https?:\/\//.test(post.link || "") ? post.link : undefined,
      description: "KISA 보안공지에서 등록 기술과 일치하는 키워드가 발견되었습니다.\n영향 제품 및 버전 범위를 원문에서 확인해 주세요.",
      color: SEVERITY_COLORS[d.sev.severity] ?? NO_SEVERITY_COLOR,
      fields,
      footer: { text: `Security Watch · ${CAUTION}` }
    }]
  };
}

async function sendWebhook(url, payload) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(15000)
  });
  // 주소에 토큰이 들어 있으므로 오류 메시지에 URL을 남기지 않음
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}

// 메일·웹훅 중 하나라도 보내면 true, 둘 다 미설정이면 false, 설정된 곳 모두 실패하면 예외
export async function sendAlert(post) {
  if (!alertConfigured()) {
    console.log("[ALERT] 메일·웹훅 미설정: 알림 발송 생략 (대시보드에는 저장됨)");
    return false;
  }
  const d = describe(post);
  const tasks = [];
  if (mailConfigured()) tasks.push({ kind: "MAIL", run: () => sendMail(post, d) });
  const urls = webhookUrls();
  if (urls.length) {
    const payload = webhookPayload(post, d);
    urls.forEach((url, i) => tasks.push({
      kind: urls.length > 1 ? `WEBHOOK#${i + 1}` : "WEBHOOK",
      run: () => sendWebhook(url, payload)
    }));
  }

  const results = await Promise.allSettled(tasks.map(t => t.run()));
  const failures = [];
  results.forEach((r, i) => {
    if (r.status === "fulfilled") console.log(`[${tasks[i].kind}] 발송 완료: ${post.title}`);
    else failures.push(`${tasks[i].kind} ${r.reason?.message || r.reason}`);
  });
  if (failures.length === tasks.length) throw new Error(failures.join(" / "));
  if (failures.length) console.error(`[ALERT] 일부 발송 실패: ${failures.join(" / ")}`);
  return true;
}
