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

// 웹훅 카드 왼쪽 색 (긴급/높음/중간/낮음, 미분류는 회색)
const SEVERITY_COLORS = { critical: 0xE74C3C, high: 0xE67E22, medium: 0xF1C40F, low: 0x3498DB };
const NO_SEVERITY_COLOR = 0x95A5A6;
const CAUTION = "키워드 일치 결과이며 실제 취약 여부를 확정한 것이 아닙니다.";

// WEBHOOK_URL: Discord/Slack 호환 수신 웹훅 주소 (쉼표로 여러 개)
function webhookUrls() {
  return String(process.env.WEBHOOK_URL || "").split(",").map(x => x.trim()).filter(Boolean);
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
