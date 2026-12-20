import "./env.js";
import express from "express";
import cron from "node-cron";
import fs from "node:fs";
import path from "node:path";
import sea from "node:sea";
import { initDb, saveDb, getSqliteVersion, listPosts, getStats, updateStatus, recomputeMatches, getMeta, setMeta } from "./db.js";
import { matchTechnologies, techMatches, keywords } from "./matcher.js";
import { getSystems, saveSystems, syncSelfRuntime, completeUpdate, undoUpdate, ackPosts, unackPosts, needsUpdate, applyReportedVersions } from "./systems.js";
import { collectKisa, backfillKisa } from "./collector.js";
import { getTechCatalog, syncKisaCatalog, hasArchive, parseSystemText } from "./catalog.js";
import { appHome, codeRoot, isSea } from "./paths.js";
import { recomputeSeverities, enrichCveScores, severityRank, isEnriching } from "./severity.js";
import { autoTargetVersion, kisaVersionExamples, impactVerdict, compareVersions, parseVersion } from "./versions.js";
import { summarizeOverview } from "./summary.js";
import { sendDueDigest, sendTestMail } from "./notifier.js";
import { getAgents, getAgent, issueToken, revokeAgent, systemIdByToken, checkSource, recordReport, parseAgentReport, pruneAgents,
  publicAgent, splitSuspicious, setHeld, takeHeld } from "./agents.js";
import { EDITION, EDITION_NAME, features, AGENT_PORT, AGENT_HOST, parseAllowList, ipAllowed, normalizeIp } from "./edition.js";
import { getSettings, updateSettings, mailPublic, saveMail } from "./settings.js";
import { execFile } from "node:child_process";
import "../public/version-guide.js"; // globalThis.pickVersion / versionGuideFor (화면과 같은 버전 변환 규칙)

const app = express();
const port = Number(process.env.PORT || 3080);
const host = process.env.HOST || "127.0.0.1";
const STATUSES = ["미확인", "확인 중", "조치 필요", "조치 완료", "영향 없음"];
const OPEN = new Set(["미확인", "확인 중", "조치 필요"]);

function recompute() {
  const systems = getSystems();
  recomputeMatches((title, content) => matchTechnologies(title, content, systems));
}

// 공지 내 추출 버전 중 해당 기술과 관련된 해결 버전 후보 고르기
function hintForTech(tech, versions = []) {
  const hay = (v) => String(v.product || "").toLowerCase();
  const hits = versions.filter(v => techMatches(hay(v), tech));
  const list = hits.length ? hits : versions;
  const out = list.map(v => {
    const ver = v.affected && v.fixed ? `${v.affected} → ${v.fixed}` : (v.fixed || v.affected);
    return `${v.product ? v.product + ": " : ""}${ver}`.trim();
  }).filter(Boolean);
  return [...new Set(out)].slice(0, 4);
}

const CLOSED_LABEL = { done: "조치 완료", na: "영향 없음" };
const postText = (p) => `${p.title}\n${p.content}`;

// 이 시스템·기술에서 아직 처리하지 않은 관련 공지
// (공지 자체가 '조치 완료/영향 없음'이거나, 이 기술에서 따로 처리한 공지는 제외)
function openPostsFor(t, matched) {
  return matched.filter(p => OPEN.has(p.status) && !t.acks?.[p.id] && techMatches(postText(p), t));
}

// 업데이트할 버전: 직접 지정한 값이 있으면 우선, 없으면 '미처리 관련 공지'의 해결 버전으로 자동 계산
// 현재 버전을 모르면 자동 계산하지 않음 (임의의 최신 버전으로 바뀌는 것을 막기 위해)
function targetInfo(t, openPosts) {
  const hasCur = !!String(t.currentVersion || "").trim();
  const auto = hasCur ? autoTargetVersion(t, openPosts) : null;
  const manual = needsUpdate(t) ? String(t.targetVersion).trim() : "";
  const autoVer = auto?.ver && auto.ver !== String(t.currentVersion || "").trim() ? auto.ver : "";
  const effective = manual || autoVer;
  return {
    effectiveTarget: effective,
    targetSource: manual ? "manual" : (autoVer ? "auto" : ""),
    autoTarget: autoVer,
    autoTargetPost: autoVer ? auto.post : "",
    patched: !effective && !!auto?.patched
  };
}

// 업데이트 완료 시 정리될 공지 / 남는 공지 계산
// 새 버전이 해결 버전 이상이거나, 공지에 이 기술의 해결 버전 정보가 없으면 정리
// 더 높은 버전을 요구하는 공지만 남김
function planUpdate(t, openPosts, target) {
  const after = { ...t, currentVersion: target };
  const close = [], remain = [];
  for (const p of openPosts) {
    const r = autoTargetVersion(after, [p]);
    (r && !r.patched ? remain : close).push(p);
  }
  return { close, remain };
}

// 공지 처리/취소 뒤 공지 자체의 상태 맞추기
// - 관련된 모든 시스템·기술이 처리 → '조치 완료'(하나라도 조치 완료) 또는 '영향 없음'
// - 일부만 처리 → '확인 중' (미확인이었거나 닫혀 있던 경우)
// - 처리한 곳이 하나도 없음(모두 취소) → 처리 전 상태로 복원 (기록이 없으면 '미확인')
// restore: { 공지 id: 처리 전 상태 } (취소한 처리 기록에서 가져옴)
function syncPostStatus(postIds, actionDate, restore = {}) {
  if (!postIds.length) return;
  const techs = getSystems().flatMap(s => s.techs || []);
  const byId = new Map(listPosts({ relevance: "matched", limit: 0 }).map(p => [p.id, p]));
  const date = /^\d{4}-\d{2}-\d{2}$/.test(String(actionDate || "")) ? actionDate : undefined;
  for (const id of new Set(postIds)) {
    const p = byId.get(id);
    if (!p) continue;
    const owners = techs.filter(t => techMatches(postText(p), t));
    if (!owners.length) continue;
    const handled = owners.filter(t => t.acks?.[id]);
    if (handled.length === owners.length) {
      if (!OPEN.has(p.status)) continue;
      const st = handled.some(t => t.acks[id].status === "done") ? CLOSED_LABEL.done : CLOSED_LABEL.na;
      updateStatus(id, st, date);
    } else if (handled.length) {
      if (p.status === "미확인" || !OPEN.has(p.status)) updateStatus(id, "확인 중", OPEN.has(p.status) ? undefined : "");
    } else if (id in restore) {
      const back = OPEN.has(restore[id]) ? restore[id] : "미확인";
      if (back !== p.status) updateStatus(id, back, OPEN.has(p.status) ? undefined : "");
    } else if (!OPEN.has(p.status)) {
      updateStatus(id, "미확인", "");
    }
  }
}

// 시스템 > 기술 목록 + 기술별 이슈(업데이트 필요, 미처리 관련 공지) + 최근 처리 내역
// 조치 기한: 공지를 안 날(게시일과 처음 수집한 날 중 늦은 날)부터 심각도별 일수
// .env DUE_DAYS="긴급,높음,중간,낮음·미분류" (기본 7,14,30,60)
const DUE = (() => {
  const d = String(process.env.DUE_DAYS || "").split(",").map(x => Number(x.trim()));
  const pick = (i, def) => (d[i] > 0 ? d[i] : def);
  return { critical: pick(0, 7), high: pick(1, 14), medium: pick(2, 30), low: pick(3, 60), "": pick(3, 60) };
})();
function dueDateOf(p) {
  const start = [String(p.published_at || "").slice(0, 10), String(p.first_seen_at || "").slice(0, 10)].filter(Boolean).sort().at(-1);
  if (!start) return "";
  const d = new Date(start + "T00:00:00Z");
  d.setUTCDate(d.getUTCDate() + (DUE[p.severity || ""] ?? DUE[""]));
  return d.toISOString().slice(0, 10);
}

// 보고 전용 서버: POST /api/agent/report 하나만, 허용 IP·요청 제한·토큰·첫 IP 고정으로 확인
function startReceiver() {
  const rx = express();
  rx.disable("x-powered-by");
  const hits = new Map(); // ip → { start, count, fails }
  const WINDOW = 10 * 60 * 1000, MAX_REQ = 30, MAX_FAIL = 5;
  rx.post("/api/agent/report", (req, res, next) => {
    const ip = normalizeIp(req.socket.remoteAddress);
    if (!ipAllowed(ip)) { console.warn(`[AGENT] 허용 IP가 아님: ${ip}`); return res.status(403).json({ error: "허용되지 않은 IP입니다." }); }
    const now = Date.now();
    let h = hits.get(ip);
    if (!h || now - h.start > WINDOW) { h = { start: now, count: 0, fails: 0 }; hits.set(ip, h); }
    h.count++;
    if (h.count > MAX_REQ || h.fails >= MAX_FAIL) return res.status(429).json({ error: "요청이 너무 많습니다. 잠시 후 다시 시도하세요." });
    req.swIp = ip; req.swHit = h;
    next();
  }, express.text({ type: () => true, limit: "64kb" }), (req, res) => {
    const sid = systemIdByToken(req.headers["x-sw-token"]);
    if (!sid) { req.swHit.fails++; return res.status(401).json({ error: "토큰이 올바르지 않습니다. Security Watch에서 설치 스크립트를 다시 받아 주세요." }); }
    const src = checkSource(sid, req.swIp);
    if (!src.ok) { req.swHit.fails++; console.warn(`[AGENT] ${sid}: 고정 IP(${src.pinnedIp})가 아닌 ${req.swIp}에서 보고 → 거부`); return res.status(403).json({ error: "이 토큰은 다른 서버에 고정되어 있습니다. Security Watch에서 IP 고정을 해제하거나 토큰을 재발급하세요." }); }
    try {
      const r = processReport(sid, typeof req.body === "string" ? req.body : "", "agent", req.swIp);
      res.json({ ok: true, system: r.sys.name, reported: r.rows.length, changed: r.applied.map(a => `${a.name} ${a.from || "-"} -> ${a.to}`),
        held: r.held.map(h => `${h.name} ${h.from} -> ${h.to} (${h.reason})`), failed: r.failed.map(f => f.name) });
    } catch (error) { res.status(400).json({ error: error.message }); }
  });
  rx.use((_req, res) => res.status(404).end());
  const srv = rx.listen(AGENT_PORT, AGENT_HOST, () => console.log(`[AGENT] 다른 서버의 보고 받기: http://${AGENT_HOST}:${AGENT_PORT}/api/agent/report (허용 IP: ${parseAllowList().join(", ") || "제한 없음"})`));
  srv.on("error", (err) => console.error(`[AGENT] 보고 수신 포트 ${AGENT_PORT} 열기 실패:`, err.message));
  return srv;
}

function localDay(d = new Date()) {
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}
// 기한이 지났거나 곧 다가오는 조치 항목 (메일 요약·트레이 알림용)
function dueItems(soonDays = 2) {
  const today = localDay();
  const soon = new Date(); soon.setDate(soon.getDate() + soonDays);
  const soonDay = localDay(soon);
  const out = [];
  for (const s of overview()) for (const t of s.techs || []) {
    if (!t.dueAt || t.dueAt > soonDay) continue;
    out.push({ system: s.name, tech: t.name, dueAt: t.dueAt, overdue: t.dueAt < today, severity: t.maxSeverity || "",
      action: t.needsUpdate ? `${t.currentVersion || "?"} → ${t.effectiveTarget} 업데이트` : "공지 확인 후 조치",
      posts: (t.posts || []).filter(p => p.due).length });
  }
  return out.sort((a, b) => a.dueAt.localeCompare(b.dueAt));
}

function overview() {
  const allPosts = listPosts({ limit: 0 });
  const agents = getAgents();
  const matched = allPosts.filter(p => p.relevance === "matched");
  const byId = new Map(matched.map(p => [p.id, p]));
  return getSystems().map(s => {
    const techs = (s.techs || []).map(t => {
      const open = openPostsFor(t, matched);
      const related = open
        .map(({ id, title, link, published_at, first_seen_at, status, action_date, cves, extracted_versions,
          severity, severity_score, severity_source, severity_detail }) => ({
          id, title, link, published_at, status, action_date: action_date || "",
          cves: (cves || []).slice(0, 6),
          versionHints: hintForTech(t, extracted_versions),
          severity: severity || "", severityScore: severity_score ?? null,
          severitySource: severity_source || "", severityDetail: severity_detail || "",
          impact: impactVerdict(t, { extracted_versions }),
          first_seen_at: first_seen_at || ""
        }))
        .map(p => ({ ...p, due: p.impact.verdict === "safe" ? "" : dueDateOf(p) }))
        // 심각도 등급 → CVSS 점수 → 최신 게시일 순으로 높은 공지를 위로
        .sort((a, b) => severityRank(b.severity) - severityRank(a.severity)
          || (b.severityScore ?? -1) - (a.severityScore ?? -1)
          || String(b.published_at || "").localeCompare(String(a.published_at || "")));
      const target = targetInfo(t, open);
      const update = !!target.effectiveTarget;
      const maxSeverity = related[0]?.severity || "";
      const maxSeverityScore = related[0]?.severityScore ?? null;
      const handled = Object.entries(t.acks || {}).map(([id, a]) => ({
        id, title: byId.get(id)?.title || "(삭제된 공지)", link: byId.get(id)?.link || "", ...a
      }));
      return {
        dueAt: related.map(p => p.due).filter(Boolean).sort()[0] || "",
        ...t, ...target, keywords: keywords(t), versionGuide: kisaVersionExamples(t, allPosts), needsUpdate: update, posts: related, maxSeverity, maxSeverityScore, handled,
        issue: update || related.length > 0
      };
    });
    const agent = publicAgent(agents[s.id]);
    return { ...s, techs, agent, local: features.localCheck && s.id === localSystemId(), issueCount: techs.filter(t => t.issue).length };
  });
}

// DNS 리바인딩 방지: 로컬 주소(또는 .env의 HOST / ALLOWED_HOSTS)로 들어온 요청만 허용
const allowedHostnames = new Set(["127.0.0.1", "localhost", "[::1]"]);
if (host && !["0.0.0.0", "::"].includes(host)) allowedHostnames.add(host.includes(":") ? `[${host}]` : host.toLowerCase());
for (const h of String(process.env.ALLOWED_HOSTS || "").split(",").map(x => x.trim().toLowerCase()).filter(Boolean)) {
  allowedHostnames.add(h);
}
function hostnameOf(hostHeader = "") {
  const h = String(hostHeader).trim().toLowerCase();
  if (h.startsWith("[")) return h.slice(0, h.indexOf("]") + 1);
  return h.replace(/:\d+$/, "");
}
app.use((req, res, next) => {
  if (!allowedHostnames.has(hostnameOf(req.headers.host))) {
    return res.status(403).json({ error: "허용되지 않은 Host 헤더입니다." });
  }
  next();
});

// CSRF 방지: 상태를 바꾸는 요청은 같은 출처(Origin)에서 온 것만 허용
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
app.use((req, res, next) => {
  if (SAFE_METHODS.has(req.method)) return next();
  const origin = req.headers.origin;
  const site = req.headers["sec-fetch-site"];
  if (site && !["same-origin", "none"].includes(site)) {
    return res.status(403).json({ error: "다른 사이트에서 보낸 요청은 허용되지 않습니다." });
  }
  if (origin) {
    let ok = false;
    try {
      const u = new URL(origin);
      ok = u.host.toLowerCase() === String(req.headers.host || "").toLowerCase();
    } catch { ok = false; }
    if (!ok) return res.status(403).json({ error: "다른 출처에서 보낸 요청은 허용되지 않습니다." });
  }
  next();
});

app.use(express.json({ limit: "1mb" }));
const publicDir = path.join(appHome, "public");
const fallbackPublicDir = path.join(codeRoot, "public");
if (fs.existsSync(publicDir)) {
  app.use(express.static(publicDir));
} else if (!isSea() && fs.existsSync(fallbackPublicDir)) {
  app.use(express.static(fallbackPublicDir));
}
if (isSea()) {
  const seaAssets = new Map([
    ["/", { key: "public/index.html", type: "text/html; charset=utf-8" }],
    ["/index.html", { key: "public/index.html", type: "text/html; charset=utf-8" }],
    ["/app.js", { key: "public/app.js", type: "application/javascript; charset=utf-8" }],
    ["/version-guide.js", { key: "public/version-guide.js", type: "application/javascript; charset=utf-8" }],
    ["/style.css", { key: "public/style.css", type: "text/css; charset=utf-8" }],
    ["/favicon.svg", { key: "public/favicon.svg", type: "image/svg+xml" }]
  ]);
  app.get([...seaAssets.keys()], (req, res, next) => {
    const entry = seaAssets.get(req.path);
    if (!entry) return next();
    res.type(entry.type).send(Buffer.from(sea.getRawAsset(entry.key)));
  });
}

// 패치노트 (앱 안의 '패치노트' 창에서 표시)
app.get("/api/changelog", (_req, res) => {
  try {
    const text = isSea()
      ? Buffer.from(sea.getRawAsset("CHANGELOG.md")).toString("utf8")
      : fs.readFileSync(path.join(codeRoot, "CHANGELOG.md"), "utf8");
    res.type("text/markdown; charset=utf-8").send(text);
  } catch { res.status(404).json({ error: "패치노트를 찾을 수 없습니다." }); }
});

let collecting = false;
let lastError = null; // { at, message }
async function runCollection() {
  if (collecting) return { skipped: true };
  collecting = true;
  try {
    const result = await collectKisa();
    setMeta("last_collect_at", new Date().toISOString());
    lastError = null;
    recomputeSeverities();
    runSeverityLookup();
    return result;
  } catch (error) {
    lastError = { at: new Date().toISOString(), message: error.message };
    throw error;
  } finally { collecting = false; }
}

// 지난 공지 가져오기는 한 번에 하나씩 차례로 실행
let backfillQueue = Promise.resolve();
let backfilling = false;
function queueBackfill(opts) {
  const job = backfillQueue.then(async () => {
    backfilling = true;
    try {
      const r = await backfillKisa(opts);
      if (r.inserted) { recomputeSeverities(); runSeverityLookup(); }
      return r;
    } finally { backfilling = false; }
  });
  backfillQueue = job.catch(() => {});
  return job;
}
const pendingTechBackfill = new Map(); // 기술명 → 지난 공지 검색 대기 타이머
const techNames = (list) => new Set(list.flatMap(s => s.techs || []).map(t => String(t.name || "").trim()).filter(Boolean));

function buildStats(systems = overview()) {
  const dbStats = getStats();
  const summary = summarizeOverview(systems);
  return {
    ...dbStats,
    pending: summary.openPostCount,
    urgent: summary.urgentPostCount,
    summary
  };
}

// 서버가 시작될 때의 코드 시각: 트레이 실행기가 파일이 더 새로우면(업데이트 후) 서버를 다시 시작하는 데 씀
function codeStampNow() {
  if (isSea()) return 0;
  let max = 0;
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const f = path.join(dir, e.name);
      if (e.isDirectory()) walk(f);
      else max = Math.max(max, fs.statSync(f).mtimeMs);
    }
  };
  try {
    for (const d of ["src", "public"]) walk(path.join(codeRoot, d));
    const cl = path.join(codeRoot, "CHANGELOG.md");
    if (fs.existsSync(cl)) max = Math.max(max, fs.statSync(cl).mtimeMs);
  } catch {}
  return Math.floor(max);
}
const codeStamp = codeStampNow();
// 수집 주기: 기본 5분. "*/N * * * *" 형태면 다음 수집 시각을 계산해 화면에 보여 줌
const POLL_CRON = process.env.POLL_CRON || "*/5 * * * *";
const pollEveryMin = Number(POLL_CRON.match(/^\*\/(\d+) \* \* \* \*$/)?.[1]) || (POLL_CRON === "* * * * *" ? 1 : 0);
function nextCollectAt(now = new Date()) {
  if (!pollEveryMin) return "";
  const d = new Date(now); d.setSeconds(0, 0);
  d.setMinutes(Math.floor(d.getMinutes() / pollEveryMin) * pollEveryMin + pollEveryMin);
  return d.toISOString();
}
app.get("/api/health", (_req, res) => res.json({
  edition: EDITION,
  editionName: EDITION_NAME,
  features,
  pollEveryMin,
  nextCollectAt: nextCollectAt(),
  ok: true,
  codeStamp,
  collecting,
  enriching: isEnriching(),
  backfilling,
  lastCollectAt: getMeta("last_collect_at") || "",
  lastErrorAt: lastError?.at || "",
  lastError: lastError?.message || ""
}));
app.get("/api/stats", (_req, res) => res.json(buildStats()));
app.get("/api/alerts/tray", (_req, res) => {
  const sevMap = { critical: "긴급", high: "높음", medium: "중간", low: "낮음" };
  const byPost = new Map();
  const due = [];
  const today = localDay();
  for (const s of overview()) {
    for (const t of s.techs || []) {
      if (t.dueAt && t.dueAt < today) {
        due.push({ id: `due:${s.id}:${t.id}:${t.dueAt}`, sev: sevMap[t.maxSeverity] || "", techs: t.name, title: `${s.name} · 기한 ${t.dueAt} 지남 (${t.needsUpdate ? `${t.currentVersion || "?"} → ${t.effectiveTarget} 업데이트` : "공지 확인"})` });
      }
      for (const p of t.posts || []) {
        const cur = byPost.get(p.id) || { id: p.id, sev: sevMap[p.severity] || "", title: p.title, techs: new Set() };
        cur.techs.add(t.name);
        byPost.set(p.id, cur);
      }
    }
  }
  const clean = (v) => String(v || "").replace(/[\t\r\n]+/g, " ").trim();
  const lines = [...byPost.values()].map(x => `${clean(x.id)}\t${clean(x.sev)}\t${clean([...x.techs].join(", "))}\t${clean(x.title)}`)
    .concat(due.map(x => `${clean(x.id)}\t${clean(x.sev)}\t${clean(x.techs)}\t${clean(x.title)}`));
  res.type("text/plain; charset=utf-8").send(lines.join("\n"));
});
app.post("/api/refresh", (_req, res) => {
  try {
    syncSelfRuntime({ nodeVersion: process.versions.node, sqliteVersion: getSqliteVersion() });
    recompute();
    recomputeSeverities();
    const openMatchedIds = listPosts({ relevance: "matched", limit: 0 }).filter(p => OPEN.has(p.status)).map(p => p.id);
    syncPostStatus(openMatchedIds);
    runSeverityLookup();
    const systems = overview();
    res.json({
      ok: true,
      systems,
      stats: buildStats(systems),
      enriching: isEnriching(),
      refreshedAt: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});
app.get("/api/posts", (req, res) => {
  const rows = listPosts({
    q: String(req.query.q || ""),
    relevance: String(req.query.relevance || "all"),
    status: String(req.query.status || "all"),
    severity: String(req.query.severity || "all")
  });
  // fields=brief: 본문·추출 버전 표를 빼서 응답을 가볍게 (새 공지 감지, 숨겨진 공지 안내용)
  if (req.query.fields === "brief") {
    return res.json(rows.map(({ content, extracted_versions, cves, ...rest }) => ({ ...rest, cves: (cves || []).slice(0, 6), cve_count: (cves || []).length })));
  }
  res.json(rows);
});
app.patch("/api/posts/:id/status", (req, res) => {
  const { status, actionDate } = req.body || {};
  if (status !== undefined && !STATUSES.includes(status)) return res.status(400).json({ error: "허용되지 않은 상태입니다." });
  if (actionDate !== undefined && actionDate !== "" && !/^\d{4}-\d{2}-\d{2}$/.test(String(actionDate))) {
    return res.status(400).json({ error: "조치 일자 형식은 YYYY-MM-DD여야 합니다." });
  }
  // 다시 처리 전 상태로 바꾸면 조치 일자도 비움 (일자를 같이 보낸 경우는 그 값 사용)
  const date = actionDate === undefined && status !== undefined && OPEN.has(status) ? "" : actionDate;
  const updated = updateStatus(req.params.id, status, date);
  if (!updated) return res.status(404).json({ error: "공지를 찾을 수 없습니다." });
  // 보안공지에서 다시 '미확인/확인 중/조치 필요'로 바꾸면 모든 시스템에서 다시 이슈로 보이게 함
  if (status !== undefined && OPEN.has(status)) unackPosts(null, null, [req.params.id]);
  res.json({ ok: true, ...updated });
});

app.get("/api/systems", (_req, res) => res.json(overview()));
// 시스템 관리에서 새로 입력한 기술: KISA 공지에 적힌 해결 버전 형식 (현재 버전 입력 안내용)
app.get("/api/version-guide", (req, res) => {
  const name = String(req.query.name || "").trim().slice(0, 80);
  if (!name) return res.json({ examples: [], kind: "", parts: 0 });
  res.json(kisaVersionExamples({ name, aliases: [] }, listPosts({ limit: 0 })));
});
app.put("/api/systems", (req, res) => {
  try {
    const before = techNames(getSystems());
    const saved = saveSystems(req.body);
    pruneAgents(saved.map(s => s.id));
    recompute();
    const openMatchedIds = listPosts({ relevance: "matched", limit: 0 }).filter(p => OPEN.has(p.status)).map(p => p.id);
    syncPostStatus(openMatchedIds);
    res.json(overview());
    // 새로 등록한 기술은 지난 2년 공지를 제목으로 검색해 가져옴 (RSS에는 최신 10건만 있음)
    // 자동 저장 중 입력하다 만 이름으로 검색하지 않도록 잠시 기다렸다가, 그때도 등록돼 있는 이름만 검색
    for (const name of techNames(getSystems())) {
      if (before.has(name)) continue;
      clearTimeout(pendingTechBackfill.get(name));
      pendingTechBackfill.set(name, setTimeout(() => {
        pendingTechBackfill.delete(name);
        if (!techNames(getSystems()).has(name)) return;
        queueBackfill({ keyword: name, days: 730, maxPages: 3 })
          .catch(err => console.warn(`[BACKFILL] '${name}' 검색 실패: ${err.message}`));
      }, 20000));
    }
  }
  catch (error) { res.status(400).json({ error: error.message }); }
});
// ───────── 버전 보고 처리 (2단계: 이 PC 자체 점검, 3단계: 다른 서버의 보고) ─────────
// 의심스러운 변경(버전이 낮아짐, 메이저가 바뀜)은 바로 반영하지 않고 보류 → 화면에서 확인 후 적용
function processReport(sid, text, source, from = "") {
  const sys = getSystems().find(s => s.id === sid);
  if (!sys) throw new Error("시스템이 삭제되었습니다.");
  const rows = parseAgentReport(text, sys.techs || [], globalThis);
  const { apply, held } = splitSuspicious(rows, compareVersions, parseVersion);
  const applied = applyReportedVersions(sid, apply.map(r => ({ techId: r.techId, to: r.to })), source);
  setHeld(sid, held);
  const failed = rows.filter(r => !r.to).map(r => ({ name: r.name, raw: r.raw }));
  const reported = new Set(rows.map(r => r.techId));
  const missing = (sys.techs || []).filter(t => !reported.has(t.id)).map(t => t.name);
  recordReport(sid, { source, from, techs: rows.length, applied, held: held.map(h => ({ name: h.name, from: h.from, to: h.to, reason: h.reason })), failed, missing });
  if (applied.length) {
    recompute();
    syncPostStatus(listPosts({ relevance: "matched", limit: 0 }).filter(p => OPEN.has(p.status)).map(p => p.id));
  }
  console.log(`[${source === "local" ? "LOCAL" : "AGENT"}] ${sys.name}: 보고 ${rows.length}건, 변경 ${applied.length}건, 보류 ${held.length}건${from ? ` (${from})` : ""}`);
  return { sys, rows, applied, held, failed };
}

const receiverInfo = () => ({ edition: EDITION, enabled: features.receiver, port: AGENT_PORT, allowIps: parseAllowList() });
app.get("/api/agents/:sid", (req, res) => {
  res.json({ ...(publicAgent(getAgent(req.params.sid)) || { enabled: false }), receiver: receiverInfo() });
});
app.post("/api/agents/:sid/token", (req, res) => {
  if (!features.receiver) return res.status(403).json({ error: "다른 서버의 보고 받기는 3단계에서 AGENT_RECEIVER=on일 때만 쓸 수 있습니다." });
  if (!getSystems().some(s => s.id === req.params.sid)) return res.status(404).json({ error: "먼저 시스템을 저장해 주세요." });
  res.json({ token: issueToken(req.params.sid) });
});
app.delete("/api/agents/:sid", (req, res) => { revokeAgent(req.params.sid); res.json({ ok: true, systems: overview() }); });
// 보류된 변경 적용 / 무시
app.post("/api/agents/:sid/held", (req, res) => {
  try {
    const ids = Array.isArray(req.body?.techIds) ? req.body.techIds.map(String) : [];
    const taken = takeHeld(req.params.sid, ids);
    if (req.body?.apply && taken.length) {
      applyReportedVersions(req.params.sid, taken.map(h => ({ techId: h.techId, to: h.to })), "agent");
      recompute();
      syncPostStatus(listPosts({ relevance: "matched", limit: 0 }).filter(p => OPEN.has(p.status)).map(p => p.id));
    }
    res.json({ ok: true, systems: overview() });
  } catch (error) { res.status(400).json({ error: error.message }); }
});

// 2단계: 이 PC 자체 점검 (네트워크 수신 없음, 이 PC에서 버전 확인 명령만 실행)
const localSystemId = () => getSettings().localSystemId || "";
function runLocalCheck() {
  return new Promise((resolve, reject) => {
    if (!features.localCheck) return reject(new Error("이 PC 자동 점검은 2단계 이상에서 쓸 수 있습니다."));
    const sid = localSystemId();
    const sys = getSystems().find(s => s.id === sid);
    if (!sys) return reject(new Error("'이 PC'로 지정한 시스템이 없습니다."));
    const win = process.platform === "win32";
    const { script } = globalThis.buildVersionScript(sys.name, sys.techs || [], win ? "ps" : "sh");
    const [cmd, args] = win
      ? ["powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8\n" + script]]
      : ["sh", ["-c", script]];
    execFile(cmd, args, { cwd: getSettings().localAppDir || appHome, timeout: 120000, windowsHide: true, maxBuffer: 1024 * 1024, encoding: "utf8" },
      (err, stdout) => {
        if (err && !stdout) return reject(new Error("버전 확인 명령을 실행하지 못했습니다: " + err.message));
        try { const r = processReport(sid, stdout, "local"); resolve(r); } catch (e) { reject(e); }
      });
  });
}
app.put("/api/local-check", (req, res) => {
  if (!features.localCheck) return res.status(403).json({ error: "이 PC 자동 점검은 2단계 이상에서 쓸 수 있습니다." });
  const sid = String(req.body?.systemId || "");
  if (sid && !getSystems().some(s => s.id === sid)) return res.status(404).json({ error: "시스템을 찾을 수 없습니다." });
  updateSettings({ localSystemId: sid });
  res.json({ ok: true, systems: overview() });
});
app.post("/api/local-check/run", async (_req, res) => {
  try {
    const r = await runLocalCheck();
    res.json({ ok: true, applied: r.applied, held: r.held.map(h => ({ name: h.name, from: h.from, to: h.to, reason: h.reason })), failed: r.failed.map(f => f.name), systems: overview() });
  } catch (error) { res.status(400).json({ error: error.message }); }
});

// 1단계: 메일 설정 (앱 화면에서)
app.get("/api/settings/mail", (_req, res) => res.json(mailPublic()));
app.put("/api/settings/mail", (req, res) => {
  try { res.json(saveMail(req.body || {})); } catch (error) { res.status(400).json({ error: error.message }); }
});
app.post("/api/settings/mail/test", async (_req, res) => {
  try { await sendTestMail(); res.json({ ok: true }); } catch (error) { res.status(400).json({ error: error.message }); }
});

function techOf(sid, tid) {
  const tech = getSystems().find(s => s.id === sid)?.techs?.find(t => t.id === tid);
  if (!tech) throw new Error("기술을 찾을 수 없습니다.");
  return tech;
}
const brief = (p) => ({ id: p.id, title: p.title });
const statusMap = (posts) => Object.fromEntries(posts.map(p => [p.id, p.status]));

// 업데이트 완료 미리보기: 업데이트할 버전과 정리될/남는 공지
app.get("/api/systems/:sid/techs/:tid/complete", (req, res) => {
  try {
    const tech = techOf(req.params.sid, req.params.tid);
    const open = openPostsFor(tech, listPosts({ relevance: "matched", limit: 0 }));
    const target = targetInfo(tech, open).effectiveTarget;
    if (!target) return res.status(400).json({ error: "업데이트할 버전이 없습니다." });
    const { close, remain } = planUpdate(tech, open, target);
    res.json({ from: tech.currentVersion || "", target, close: close.map(brief), remain: remain.map(brief) });
  } catch (error) { res.status(400).json({ error: error.message }); }
});
app.post("/api/systems/:sid/techs/:tid/complete", (req, res) => {
  try {
    const tech = techOf(req.params.sid, req.params.tid);
    const open = openPostsFor(tech, listPosts({ relevance: "matched", limit: 0 }));
    const target = targetInfo(tech, open).effectiveTarget;
    const { close } = target ? planUpdate(tech, open, target) : { close: [] };
    const { acked } = completeUpdate(req.params.sid, req.params.tid, req.body?.actionDate, target, close.map(p => p.id), statusMap(close));
    recompute();
    syncPostStatus(acked, req.body?.actionDate);
    res.json(overview());
  } catch (error) { res.status(400).json({ error: error.message }); }
});
app.post("/api/systems/:sid/techs/:tid/undo", (req, res) => {
  try {
    const { reopened, removed } = undoUpdate(req.params.sid, req.params.tid);
    recompute();
    syncPostStatus(reopened, undefined, removed);
    res.json(overview());
  } catch (error) { res.status(400).json({ error: error.message }); }
});
// 이 시스템·기술에서만 공지 처리: { status: "done" | "na", postIds?: [...] (생략 시 미처리 공지 전체), actionDate? }
app.post("/api/systems/:sid/techs/:tid/ack", (req, res) => {
  try {
    const tech = techOf(req.params.sid, req.params.tid);
    const open = openPostsFor(tech, listPosts({ relevance: "matched", limit: 0 }));
    const openIds = open.map(p => p.id);
    const wanted = Array.isArray(req.body?.postIds) ? req.body.postIds.map(String).filter(id => openIds.includes(id)) : openIds;
    if (!wanted.length) return res.status(400).json({ error: "처리할 공지가 없습니다." });
    const ids = ackPosts(req.params.sid, req.params.tid, wanted, req.body?.status, req.body?.actionDate, statusMap(open));
    syncPostStatus(ids, req.body?.actionDate);
    res.json({ acked: ids, systems: overview() });
  } catch (error) { res.status(400).json({ error: error.message }); }
});
app.post("/api/systems/:sid/techs/:tid/unack", (req, res) => {
  try {
    techOf(req.params.sid, req.params.tid);
    const ids = Array.isArray(req.body?.postIds) ? req.body.postIds.map(String) : [];
    const removed = unackPosts(req.params.sid, req.params.tid, ids);
    syncPostStatus(Object.keys(removed), undefined, removed);
    res.json(overview());
  } catch (error) { res.status(400).json({ error: error.message }); }
});

// 지난 공지 가져오기: { days } (7~365일)
app.post("/api/backfill", async (req, res) => {
  const days = Math.min(365, Math.max(7, Number(req.body?.days) || 90));
  try { res.json(await queueBackfill({ days, maxPages: 40 })); }
  catch (error) { res.status(502).json({ error: error.message }); }
});
app.post("/api/collect", async (_req, res) => {
  try { res.json(await runCollection()); }
  catch (error) { console.error("[RSS]", error); res.status(502).json({ error: error.message }); }
});

// NVD에서 CVSS 점수 조회 (백그라운드, 요청 제한 때문에 천천히 진행)
function runSeverityLookup() {
  enrichCveScores().catch(err => console.warn("[NVD] 심각도 조회 실패:", err.message));
}
app.post("/api/severity/refresh", (_req, res) => {
  const updated = recomputeSeverities();
  runSeverityLookup();
  res.json({ ok: true, updated });
});

let syncingCatalog = false;
app.get("/api/catalog", (req, res) => res.json(getTechCatalog(String(req.query.q || ""))));
app.post("/api/catalog/sync", async (_req, res) => {
  if (syncingCatalog) return res.status(409).json({ error: "이미 추천 목록을 갱신 중입니다." });
  syncingCatalog = true;
  try {
    const r = await syncKisaCatalog(15);
    res.json({ ok: true, count: r.items.length, ...getTechCatalog("") });
  } catch (error) {
    res.status(502).json({ error: error.message });
  } finally {
    syncingCatalog = false;
  }
});
app.post("/api/catalog/parse", (req, res) => {
  try { res.json(parseSystemText(req.body?.text || "")); }
  catch (error) { res.status(400).json({ error: error.message }); }
});

async function start() {
  await initDb();
  syncSelfRuntime({ nodeVersion: process.versions.node, sqliteVersion: getSqliteVersion() });
  recompute();
  recomputeSeverities();
  const server = app.listen(port, host, () => {
    console.log(`Security Watch: http://${host}:${port}`);
    console.log(`RSS 주기: ${POLL_CRON}`);
    runCollection().catch(error => console.error("[RSS] 최초 수집 실패:", error.message));
    // 처음 한 번: 설치 전 공지(기본 최근 90일)를 게시판 목록에서 가져옴
    if (getMeta("backfill_done") !== "true") {
      const days = Math.min(365, Math.max(7, Number(process.env.KISA_BACKFILL_DAYS) || 90));
      queueBackfill({ days, maxPages: 40 })
        .then(() => setMeta("backfill_done", "true"))
        .catch(err => console.warn("[BACKFILL] 지난 공지 가져오기 실패:", err.message));
    }
    if (!hasArchive()) syncKisaCatalog(15).catch(err => console.warn("[CATALOG] 초기 동기화 실패:", err.message));
  });
  server.on("error", (err) => {
    if (err.code === "EADDRINUSE") {
      console.error(`[BOOT] ${port} 포트를 이미 쓰고 있습니다. Security Watch가 이미 실행 중이면 트레이 아이콘 우클릭 → '서버 재시작'을 누르거나, Security-Watch.vbs를 다시 실행하세요.`);
      process.exit(1);
    }
    console.error(`[BOOT] 서버 리스닝 실패 (${host}:${port}):`, err.message);
    process.exit(1);
  });

  // 3단계: 다른 서버의 보고 받기 (켰을 때만). 대시보드와 다른 포트에서 보고 1개 경로만 받음
  let receiver = null;
  if (features.receiver) receiver = startReceiver();
  else if (features.receiverRequested) console.log("[AGENT] 3단계이지만 AGENT_RECEIVER=on이 아니어서 다른 서버의 보고는 받지 않습니다.");

  // 2단계: 이 PC 자체 점검 (매일 09:05)
  const localTask = features.localCheck ? cron.schedule(process.env.LOCAL_CHECK_CRON || "5 9 * * *", () => {
    if (localSystemId()) runLocalCheck().catch(err => console.warn("[LOCAL] 자체 점검 실패:", err.message));
  }) : null;

  const task = cron.schedule(POLL_CRON, () => {
    runCollection().catch(error => console.error("[RSS] 정기 수집 실패:", error.message));
  });

  // 매일 아침 조치 기한 요약 메일 (SMTP 설정 시, 하루 한 번)
  const digestTask = cron.schedule(process.env.DIGEST_CRON || "0 9 * * *", () => {
    const day = localDay();
    if (getMeta("last_digest_day") === day) return;
    sendDueDigest(dueItems(), day)
      .then(sent => { if (sent) setMeta("last_digest_day", day); })
      .catch(err => console.warn("[MAIL] 조치 기한 요약 발송 실패:", err.message));
  });

  const shutdown = () => {
    try { digestTask.stop(); } catch {}
    try { localTask?.stop(); } catch {}
    try { receiver?.close(); } catch {}
    try { task.stop(); } catch {}
    try { saveDb(); } catch {}
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2000).unref();
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

start().catch(err => {
  console.error("[BOOT] 서버 시작 실패:", err);
  process.exit(1);
});
