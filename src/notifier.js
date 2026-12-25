import crypto from "node:crypto";
import nodemailer from "nodemailer";
import { computeSeverity, severityLabel } from "./severity.js";
import { getCveScores } from "./db.js";
import { mailConfig, mailConfigured, webhookConfigured, webhookUrls } from "./settings.js";
import { getSystems } from "./systems.js";
import { impactVerdict, autoTargetVersion } from "./versions.js";

function transport() {
  const c = mailConfig();
  if (c.passError) throw new Error(c.passError);
  return nodemailer.createTransport({ host: c.host, port: c.port, secure: c.secure, auth: c.user ? { user: c.user, pass: c.pass } : undefined });
}
const recipients = () => mailConfig().to.split(",").map(x => x.trim()).filter(Boolean);
const sender = () => mailConfig().from;

async function sendTestMail() {
  await transport().sendMail({ from: sender(), to: recipients(), subject: "[Security Watch] 테스트 메일",
    text: "Security Watch 메일 설정이 정상입니다. 관련 KISA 공지 알림이 이 주소로 발송됩니다." });
}
// 설정한 곳(메일, 웹훅)에 모두 테스트 알림을 보내고, 실패한 곳을 알려 줌
export async function sendTestAlert() {
  const jobs = [];
  if (mailConfigured()) jobs.push(["메일", sendTestMail]);
  if (webhookConfigured()) jobs.push(["Discord", () => postWebhooks({ title: "Security Watch 테스트 알림", color: NO_SEVERITY_COLOR,
    description: "웹훅 설정이 정상입니다. 관련 KISA 공지 알림이 이 채널로 발송됩니다." })]);
  if (!jobs.length) throw new Error("메일 계정과 받는 사람, 또는 Discord 웹훅 주소를 먼저 입력해 주세요.");
  const results = await Promise.allSettled(jobs.map(([, run]) => run()));
  const failed = results.flatMap((r, i) => (r.status === "rejected" ? [`${jobs[i][0]}: ${r.reason.message}`] : []));
  if (failed.length) throw new Error(failed.join(" / "));
  return jobs.map(j => j[0]);
}

const MAX_LINES = 30; // 시스템이 많아도 메일이 너무 길지 않게
// 알림 메일의 제목과 본문. 등록한 시스템마다 공지의 버전 표와 비교한 결과를 적음
export function composeAlert(post, systems, scores = new Map()) {
  const names = new Set((post.matches || []).map(m => String(m.name).toLowerCase()));
  const need = [], check = [], safe = [];
  const techs = new Map(); // 기술 이름 → { rank, vers }: 시스템 이름 없이 기술별로 가장 급한 판정 (웹훅 카드용)
  const mark = (name, rank, ver) => {
    const x = techs.get(name) || { rank: 0, vers: new Set() };
    x.rank = Math.max(x.rank, rank);
    if (ver) x.vers.add(ver);
    techs.set(name, x);
  };
  for (const s of systems) for (const t of s.techs || []) {
    if (!names.has(String(t.name).toLowerCase())) continue;
    const v = impactVerdict(t, post);
    const who = `- ${s.name} / ${t.name}`;
    const now = t.currentVersion || "버전 미입력";
    if (v.verdict === "vulnerable") {
      const ver = autoTargetVersion(t, [post])?.ver;
      mark(t.name, 3, ver);
      need.push({ name: t.name, ver, line: `${who}: ${now} → ${ver ? `${ver} 이상` : v.fixed || "원문 확인"}` });
    } else if (v.verdict === "safe") { mark(t.name, 1); safe.push(`${who}: ${now}`); }
    else { mark(t.name, 2); check.push(`${who}: ${now}\n  ${v.reason}`); }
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
    severity: sev.severity, sevText, tag, techs,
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
  const { subject, text } = composeAlert(post, getSystems(), getCveScores(post.cves || []));
  await transport().sendMail({ from: sender(), to: recipients(), subject, text });
  console.log(`[MAIL] 발송 완료: ${post.title}`);
}

/* ───────── 웹훅 (Discord 형식) ───────── */
// 카드 왼쪽 색 (긴급/높음/중간/낮음, 미분류는 회색)
const SEVERITY_COLORS = { critical: 0xE74C3C, high: 0xE67E22, medium: 0xF1C40F, low: 0x3498DB };
const NO_SEVERITY_COLOR = 0x95A5A6;
const clip = (text, max) => {
  const s = String(text || "").trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
};

// 주소 형식이 틀리면 Discord가 카드 전체를 거절(HTTP 400)하므로 바른 형식으로 바꾸고, 안 되면 뺌
const cardUrl = (link) => { try { const u = new URL(link); return /^https?:$/.test(u.protocol) ? u.href : undefined; } catch { return undefined; } };

// 카드는 회사 밖 메신저로 나가므로 시스템 이름과 지금 쓰는 버전은 넣지 않음 (기술 이름과 올릴 버전만)
export function webhookCard(post, systems, scores = new Map()) {
  const a = composeAlert(post, systems, scores);
  const techs = [...a.techs].sort((x, y) => y[1].rank - x[1].rank).map(([name, t]) =>
    `- ${name}: ${t.rank === 3 ? (t.vers.size ? `${[...t.vers].join(", ")} 이상으로 업데이트` : "업데이트 필요 (원문 확인)") : t.rank === 2 ? "확인 필요" : "해당 없음"}`);
  const cves = [...new Set(post.cves || [])];
  return {
    title: clip(a.tag + post.title, 256),
    url: cardUrl(post.link),
    description: "등록한 기술과 관련된 KISA 보안공지입니다. 업데이트하기 전에 원문을 확인해 주세요.",
    color: SEVERITY_COLORS[a.severity] ?? NO_SEVERITY_COLOR,
    fields: [
      { name: "심각도", value: a.sevText, inline: true },
      { name: "게시일", value: String(post.publishedAt || "").slice(0, 10) || "확인 필요", inline: true },
      { name: "관련 기술", value: clip(techs.join("\n") || (post.matches || []).map(m => `- ${m.name}`).join("\n") || "-", 1024) },
      ...(cves.length ? [{ name: "CVE", value: clip(cves.slice(0, 15).join(", ") + (cves.length > 15 ? ` 외 ${cves.length - 15}건` : ""), 1024) }] : [])
    ]
  };
}

// done: 이미 보낸 곳 (주소 대신 해시). 한 곳이라도 실패하면 예외를 던지고, 보낸 곳은 done에 남김
async function postWebhooks(card, done = []) {
  const body = JSON.stringify({ username: process.env.WEBHOOK_USERNAME || "Security Watch", embeds: [card], allowed_mentions: { parse: [] } });
  const errors = [];
  for (const url of webhookUrls()) {
    const id = crypto.createHash("sha256").update(url).digest("hex").slice(0, 12);
    if (done.includes(id)) continue;
    try {
      const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body, redirect: "error", signal: AbortSignal.timeout(15000) });
      await res.body?.cancel();
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      done.push(id);
    } catch (err) {
      // 주소에 토큰이 들어 있으므로 상태 코드와 오류 이름만 남김
      errors.push(/^HTTP \d+$/.test(err.message) ? err.message : err.name === "TimeoutError" ? "응답 시간 초과" : `연결 실패${err.cause?.code ? ` (${err.cause.code})` : ""}`);
    }
  }
  if (errors.length) throw new Error(errors.join(", "));
}

export async function sendWebhookAlert(post, done) {
  await postWebhooks(webhookCard(post, getSystems(), getCveScores(post.cves || [])), done);
  console.log(`[WEBHOOK] 발송 완료: ${post.title}`);
}
