import "./env.js";
import express from "express";
import cron from "node-cron";
import fs from "node:fs";
import crypto from "node:crypto";
import path from "node:path";
import sea from "node:sea";
import { initDb, saveDb, getSqliteVersion, listPosts, getStats, updateStatus, recomputeMatches, getMeta, setMeta, getDataRev, getSavedRev, refreshIfChanged, refreshInBackground, flushDb, listUnnotifiedMatched, updateNotified } from "./db.js";
import { matchTechnologies, techMatches, keywords } from "./matcher.js";
import { getSystems, getDeletedHistory, saveSystemsMerged, lastSystemsRev, systemsRev, syncSelfRuntime, completeUpdate, undoUpdate, ackPosts, unackPosts, needsUpdate, applyReportedVersions } from "./systems.js";
import { collectKisa, backfillKisa } from "./collector.js";
import { getTechCatalog, syncKisaCatalog, hasArchive, parseSystemText } from "./catalog.js";
import { appHome, codeRoot, isSea } from "./paths.js";
import { recomputeSeverities, enrichCveScores, severityRank, isEnriching } from "./severity.js";
import { autoTargetVersion, kisaVersionExamples, impactVerdict } from "./versions.js";
import { summarizeOverview } from "./summary.js";
import { buildStatusWorkbook } from "./exportBook.js";
import { startStatusFile, statusFileInfo } from "./statusFile.js";
import { sendDueDigest, sendTestMail } from "./notifier.js";
import { getAgents, getAgent, pruneAgents, publicAgent, takeHeld } from "./agents.js";
import { EDITION, EDITION_NAME, APP_VERSION, features } from "./edition.js";
import { getSettings, mailPublic, saveMail, isMailSender, sharedSettingsInfo } from "./settings.js";
import { sharedMode, actor, pcId, withLock } from "./shared.js";
import { sendAlert } from "./notifier.js";
import { buildBackup, backupSummary, restoreBackup, applyPendingStates, autoBackup, listBackupFiles, backupDir } from "./backup.js";
import "../public/version-guide.js"; // globalThis.pickVersion / versionGuideFor (화면과 같은 버전 변환 규칙)

const app = express();

// 서버가 잠깐 멈추면(트레이가 '중지됨'으로 보는 원인) 무엇을 하던 중이었는지 로그에 남김
const activeRequests = new Map(); let reqSeq = 0;
app.use((req, res, next) => {
  const id = ++reqSeq;
  activeRequests.set(id, `${req.method} ${req.path}`);
  res.on("close", () => activeRequests.delete(id));
  next();
});
let lagLast = Date.now();
setInterval(() => {
  const now = Date.now(), lag = now - lagLast - 500;
  lagLast = now;
  if (lag > 1500) {
    const busy = [collecting && "수집", backfilling && "지난 공지 가져오기", isEnriching() && "CVSS 조회"].filter(Boolean).join(", ") || "-";
    console.warn(`[LAG] 서버가 ${(lag / 1000).toFixed(1)}초 동안 응답하지 못했습니다 · 진행 중: ${busy} · 요청: ${[...activeRequests.values()].slice(0, 5).join(", ") || "-"}`);
  }
}, 500).unref();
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
    autoTargetKb: autoVer && !manual ? auto.kb || "" : "",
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

// 화면·트레이·통계가 1분마다 부르므로, 데이터(공지·시스템·에이전트)가 그대로면 지난 결과를 그대로 씀 (읽기 전용으로만 사용)
let overviewCache = { key: "", value: null };
function overview() {
  const systemsList = getSystems();
  const agents = getAgents();
  overviewRev = lastSystemsRev();
  const key = [getDataRev(), overviewRev, localSystemId(), JSON.stringify(agents)].join("|");
  if (overviewCache.key === key && overviewCache.value) return overviewCache.value;
  const value = buildOverview(systemsList, agents);
  overviewCache = { key, value };
  return value;
}
function buildOverview(systemsList, agents) {
  const allPosts = listPosts({ limit: 0 });
  const matched = allPosts.filter(p => p.relevance === "matched");
  const byId = new Map(matched.map(p => [p.id, p]));
  return systemsList.map(s => {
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
        // 실제로 영향이 있는 공지(취약) → 심각도 등급 → CVSS 점수 → 최신 게시일 순으로 위로
        .sort((a, b) => (b.impact.verdict === "vulnerable") - (a.impact.verdict === "vulnerable")
          || severityRank(b.severity) - severityRank(a.severity)
          || (b.severityScore ?? -1) - (a.severityScore ?? -1)
          || String(b.published_at || "").localeCompare(String(a.published_at || "")));
      const target = targetInfo(t, open);
      const update = !!target.effectiveTarget;
      // 가장 높은 심각도 (목록은 '취약' 공지가 위로 오므로 따로 계산)
      const top = [...related].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || (b.severityScore ?? -1) - (a.severityScore ?? -1))[0];
      const maxSeverity = top?.severity || "";
      const maxSeverityScore = top?.severityScore ?? null;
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
// 보안 헤더: 다른 사이트가 대시보드를 iframe으로 띄워 클릭을 가로채지 못하게(클릭재킹), MIME 추측 금지
app.disable("x-powered-by");
app.use((_req, res, next) => {
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Content-Security-Policy", "frame-ancestors 'none'");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  next();
});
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

// 백업 가져오기만 큰 본문 허용 (처리 이력이 많으면 수 MB)
const jsonSmall = express.json({ limit: "1mb" });
const jsonLarge = express.json({ limit: "30mb" });
app.use((req, res, next) => (req.path === "/api/backup/restore" ? jsonLarge : jsonSmall)(req, res, next));
// 공용 폴더 모드: 요청마다 다른 PC가 저장한 최신 DB인지 확인하고,
// 시스템 목록을 돌려줄 때는 그 목록의 판(rev)을 같이 알려 줌 (화면이 저장할 때 다시 보냄 → 동시 편집 합치기)
let overviewRev = "";
app.use((req, res, next) => {
  if (!req.path.startsWith("/api/")) return next();
  if (sharedMode) refreshInBackground(); // 다른 PC 변경은 백그라운드로 읽고, 화면은 /api/rev로 새로 고침
  overviewRev = "";
  const json = res.json.bind(res);
  res.json = (body) => {
    if (overviewRev && (Array.isArray(body) || Array.isArray(body?.systems))) res.set("X-Systems-Rev", overviewRev);
    return json(body);
  };
  next();
});
// 화면 파일은 매번 새 버전인지 확인 (프로그램을 업데이트한 뒤 예전 화면이 남아 있지 않게)
const staticOpts = { setHeaders: (res) => res.setHeader("Cache-Control", "no-cache") };
const publicDir = path.join(appHome, "public");
const fallbackPublicDir = path.join(codeRoot, "public");
if (fs.existsSync(publicDir)) {
  app.use(express.static(publicDir, staticOpts));
} else if (!isSea() && fs.existsSync(fallbackPublicDir)) {
  app.use(express.static(fallbackPublicDir, staticOpts));
}
if (isSea()) {
  const seaAssets = new Map([
    ["/", { key: "public/index.html", type: "text/html; charset=utf-8" }],
    ["/index.html", { key: "public/index.html", type: "text/html; charset=utf-8" }],
    ["/app.js", { key: "public/app.js", type: "application/javascript; charset=utf-8" }],
    ["/version-guide.js", { key: "public/version-guide.js", type: "application/javascript; charset=utf-8" }],
    ["/style.css", { key: "public/style.css", type: "text/css; charset=utf-8" }],
    ["/favicon.svg", { key: "public/favicon.svg", type: "image/svg+xml" }],
    ["/favicon.ico", { key: "public/favicon.ico", type: "image/x-icon" }],
    ["/icon-256.png", { key: "public/icon-256.png", type: "image/png" }]
  ]);
  app.get([...seaAssets.keys()], (req, res, next) => {
    const entry = seaAssets.get(req.path);
    if (!entry) return next();
    res.set("Cache-Control", "no-cache").type(entry.type).send(Buffer.from(sea.getRawAsset(entry.key)));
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
// 공용 모드: 다른 PC가 수집한 새 관련 공지의 알림 메일은 메일 담당 PC가 보냄
async function sweepAlerts() {
  if (!sharedMode || !isMailSender()) return 0;
  const since = getMeta("alert_sweep_since");
  if (!since) { setMeta("alert_sweep_since", new Date().toISOString()); return 0; }
  let sent = 0;
  for (const post of listUnnotifiedMatched(since)) {
    try { if (await sendAlert(post)) { updateNotified(post.id); sent++; } }
    catch (err) { console.error(`[MAIL] 발송 실패: ${err.message}`); setMeta(`alert_failed:${post.id}`, new Date().toISOString()); }
  }
  return sent;
}
// 공용 모드: 다른 PC가 방금 수집했거나 수집 중이면 정기 수집은 건너뜀 (직접 누른 '지금 수집'은 실행)
const COLLECT_GAP_MS = Math.max(60, (pollEveryMinOf() * 60) - 60) * 1000;
function pollEveryMinOf() { return Number(String(process.env.POLL_CRON || "*/5 * * * *").match(/^\*\/(\d+) \* \* \* \*$/)?.[1]) || 5; }
function collectedRecentlyByOther() {
  const by = getMeta("last_collect_by") || "", at = Date.parse(getMeta("last_collect_start") || "");
  return !!by && by !== pcId() && Number.isFinite(at) && Date.now() - at < COLLECT_GAP_MS;
}
async function runCollection({ manual = false } = {}) {
  if (collecting) return { skipped: true };
  // 잠금 안에서 '내가 수집한다'고 먼저 기록해 두어 여러 PC가 동시에 켜져도 한 곳만 수집
  if (sharedMode) {
    let mine = false;
    try {
      mine = withLock(() => {
        refreshIfChanged();
        if (!manual && collectedRecentlyByOther()) return false;
        setMeta("last_collect_start", new Date().toISOString(), false);
        setMeta("last_collect_by", pcId(), false);
        flushDb(); // 다른 PC가 바로 볼 수 있게 잠금 안에서 저장
        return true;
      }, { waitMs: 1000 });
    } catch { mine = false; }
    if (!mine) { await sweepAlerts(); return { skipped: true, by: getMeta("last_collect_by") }; }
  }
  collecting = true;
  try {
    const result = await collectKisa();
    await sweepAlerts();
    if (applyPendingStates()) afterVersionChange();
    try { autoBackup(); } catch (err) { console.warn("[BACKUP] 자동 백업 실패:", err.message); }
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
      if (r.inserted) { recomputeSeverities(); runSeverityLookup(); if (applyPendingStates()) afterVersionChange(); }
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
  version: APP_VERSION,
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
  lastError: lastError?.message || "",
  shared: sharedMode ? { on: true, user: actor(), pc: pcId(), ...sharedSettingsInfo(), lastCollectBy: getMeta("last_collect_by") || "" } : { on: false },
  rev: dataRevNow()
}));
// 공용 모드 화면 자동 새로 고침용: 데이터(DB·시스템 목록)가 바뀌면 값이 바뀜
function dataRevNow() { return `${getDataRev()}:${systemsRev()}`; }
app.get("/api/rev", (_req, res) => res.json({ rev: dataRevNow() }));
app.get("/api/stats", (_req, res) => res.json(buildStats()));
app.get("/api/alerts/tray", (_req, res) => {
  const sevMap = { critical: "긴급", high: "높음", medium: "중간", low: "낮음" };
  const byPost = new Map();
  const due = [];
  const today = localDay();
  for (const s of overview()) {
    for (const t of s.techs || []) {
      if (t.dueAt && t.dueAt < today) {
        const todo = t.needsUpdate ? `${t.currentVersion || "?"} → ${t.effectiveTarget} 업데이트` : "관련 공지 확인";
        due.push({ id: `due:${s.id}:${t.id}:${t.dueAt}`, sev: sevMap[t.maxSeverity] || "", techs: t.name, title: `${s.name} · 기한 ${t.dueAt} 지남 (${todo})`, systems: s.name, todo });
      }
      for (const p of t.posts || []) {
        const cur = byPost.get(p.id) || { id: p.id, sev: sevMap[p.severity] || "", title: p.title, techs: new Set(), systems: new Set(), todo: new Set() };
        cur.techs.add(t.name);
        cur.systems.add(s.name);
        cur.todo.add(t.needsUpdate ? `${t.name} ${t.currentVersion || "?"} → ${t.effectiveTarget} 업데이트` : `${t.name} 영향 확인`);
        byPost.set(p.id, cur);
      }
    }
  }
  const clean = (v) => String(v || "").replace(/[\t\r\n]+/g, " ").trim();
  const short = (set) => { const a = [...set]; return a.length > 2 ? `${a.slice(0, 2).join(", ")} 외 ${a.length - 2}` : a.join(", "); };
  // 열: id, 심각도, 기술, 제목, 시스템, 할 일 (예전 트레이는 앞 4열만 씀)
  const lines = [...byPost.values()].map(x => [x.id, x.sev, [...x.techs].join(", "), x.title, short(x.systems), short(x.todo)].map(clean).join("\t"))
    .concat(due.map(x => [x.id, x.sev, x.techs, x.title, x.systems, x.todo].map(clean).join("\t")));
  res.type("text/plain; charset=utf-8").send(lines.join("\n"));
});
// 트레이가 끄기 직전에 불러, 모아 둔 변경을 바로 저장 (공용 폴더 모드는 1.5초씩 모았다가 저장하므로)
app.post("/api/flush", (_req, res) => {
  let ok = false;
  try { ok = flushDb(); } catch {}
  res.json({ ok });
});
app.post("/api/refresh", (_req, res) => {
  try {
    if (!sharedMode) syncSelfRuntime({ nodeVersion: process.versions.node, sqliteVersion: getSqliteVersion() });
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
  // 일치한 기술마다 이 공지가 실제로 해당하는지 (취약 / 해당 없음 / 확인 필요): 목록에서 바로 판단할 수 있게
  const byName = new Map();
  for (const sys of getSystems()) for (const t of sys.techs || []) {
    const k = String(t.name || "").trim().toLowerCase();
    byName.set(k, [...(byName.get(k) || []), t]);
  }
  res.json(rows.map(p => ({
    ...p,
    matched_technologies: (p.matched_technologies || []).map(m => {
      const vs = (byName.get(String(m.name || "").trim().toLowerCase()) || []).map(t => impactVerdict(t, p));
      if (!vs.length) return m;
      const vuln = vs.find(v => v.verdict === "vulnerable");
      const verdict = vuln ? "vulnerable" : vs.every(v => v.verdict === "safe") ? "safe" : "unknown";
      return { ...m, impact: { verdict, fixed: vuln?.fixed || "" } };
    })
  })));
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

// 여러 공지 상태를 한 번에 (보안공지 화면의 선택 일괄 변경, 되돌리기)
//  { ids: [...], status } 또는 { items: [{ id, status, actionDate }] }
app.post("/api/posts/status", (req, res) => {
  const body = req.body || {};
  const items = Array.isArray(body.items) ? body.items
    : Array.isArray(body.ids) ? body.ids.map(id => ({ id, status: body.status })) : [];
  if (!items.length || items.length > 1000) return res.status(400).json({ error: "바꿀 공지를 1~1000건 골라 주세요." });
  for (const it of items) {
    if (!STATUSES.includes(it.status)) return res.status(400).json({ error: "허용되지 않은 상태입니다." });
    if (it.actionDate !== undefined && it.actionDate !== "" && it.actionDate !== null && !/^\d{4}-\d{2}-\d{2}$/.test(String(it.actionDate))) {
      return res.status(400).json({ error: "조치 일자 형식은 YYYY-MM-DD여야 합니다." });
    }
  }
  const before = listPosts({ limit: 0 });
  const prev = new Map(before.map(p => [p.id, p]));
  const changed = [], reopened = [];
  for (const it of items) {
    const id = String(it.id || "");
    const old = prev.get(id);
    if (!old) continue;
    const date = it.actionDate !== undefined ? (it.actionDate || "") : (OPEN.has(it.status) ? "" : undefined);
    const u = updateStatus(id, it.status, date, false);
    if (!u) continue;
    changed.push({ id, status: u.status, action_date: u.action_date, before: { status: old.status, actionDate: old.action_date || "" } });
    if (OPEN.has(it.status)) reopened.push(id);
  }
  if (changed.length) saveDb();
  if (reopened.length) unackPosts(null, null, reopened);
  res.json({ ok: true, changed });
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
    const saved = saveSystemsMerged(req.body, String(req.get("X-Base-Rev") || ""));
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
// ───────── 단계별 기능 공통 ─────────
// 2단계(이 PC 자체 점검)와 3단계(다른 서버 보고 받기) 코드는 각각 localcheck.js / receiver.js에만 있고,
// 단계별 실행 파일을 만들 때 그 단계에 없는 모듈은 번들에서 빠짐 (scripts/build-exe.mjs, __SW_EDITION__)
function afterVersionChange() {
  recompute();
  syncPostStatus(listPosts({ relevance: "matched", limit: 0 }).filter(p => OPEN.has(p.status)).map(p => p.id));
}
const ctx = { overview, afterVersionChange, receiverInfo: () => ({ edition: EDITION, enabled: false, compiled: false }) };
const localSystemId = () => (features.localCheck ? getSettings().localSystemId || "" : "");

app.get("/api/agents/:sid", (req, res) => {
  res.json({ ...(publicAgent(getAgent(req.params.sid)) || { enabled: false }), receiver: ctx.receiverInfo() });
});
// 자동 점검·보고에서 보류된 변경 적용 / 무시
app.post("/api/agents/:sid/held", (req, res) => {
  try {
    const ids = Array.isArray(req.body?.techIds) ? req.body.techIds.map(String) : [];
    const taken = takeHeld(req.params.sid, ids);
    if (req.body?.apply && taken.length) {
      applyReportedVersions(req.params.sid, taken.map(h => ({ techId: h.techId, to: h.to })), "agent");
      afterVersionChange();
    }
    res.json({ ok: true, systems: overview() });
  } catch (error) { res.status(400).json({ error: error.message }); }
});

// 백업 내보내기·가져오기 (시스템·처리 기록 + 공지 상태 + 화면 설정, 메일 비밀번호 제외)
app.get("/api/backup", (_req, res) => {
  const b = buildBackup();
  const day = new Date().toLocaleDateString("sv-SE");
  res.setHeader("Content-Disposition", `attachment; filename="security-watch-backup-${day}.json"`);
  res.type("application/json").send(JSON.stringify(b, null, 2));
});
// 사람이 읽기 쉬운 엑셀 현황: 버튼으로 받거나, 프로그램 폴더의 Security-Watch-현황.xlsx(자동 새로 고침)를 열어 봄
const statusWorkbook = () => buildStatusWorkbook({ systems: overview(), posts: listPosts({ limit: 0 }), deleted: getDeletedHistory() });
app.get("/api/export/status-file", (_req, res) => res.json(statusFileInfo()));
app.get("/api/export/xlsx", (_req, res) => {
  const d = new Date(), p = (n) => String(n).padStart(2, "0");
  const stamp = `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}`;
  const buf = statusWorkbook();
  const name = `Security-Watch-현황-${stamp}.xlsx`;
  res.setHeader("Content-Disposition", `attachment; filename="Security-Watch-${stamp}.xlsx"; filename*=UTF-8''${encodeURIComponent(name)}`);
  res.type("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet").send(buf);
});
app.get("/api/backup/info", (_req, res) => res.json({ dir: backupDir(), files: listBackupFiles().slice(0, 20), current: backupSummary(buildBackup()), lastAuto: getMeta("last_auto_backup_day") || "" }));
app.post("/api/backup/restore", (req, res) => {
  try {
    const r = restoreBackup(req.body);
    pruneAgents(getSystems().map(s => s.id));
    afterVersionChange();
    res.json({ ok: true, ...r });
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
  try { res.json(await runCollection({ manual: true })); }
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
  // 단계별 모듈: 실행 파일에서는 __SW_EDITION__이 숫자로 박혀, 해당 단계가 아니면 아래 import 자체가 번들에서 사라짐
  let localTask = null, receiver = null;
  if (typeof __SW_EDITION__ === "undefined" || __SW_EDITION__ >= 2) {
    if (features.localCheck) localTask = (await import("./localcheck.js")).setupLocalCheck(app, ctx);
  }
  if (typeof __SW_EDITION__ === "undefined" || __SW_EDITION__ >= 3) {
    if (features.receiverRequested) receiver = (await import("./receiver.js")).setupReceiver(app, ctx);
  }
  if (!sharedMode) syncSelfRuntime({ nodeVersion: process.versions.node, sqliteVersion: getSqliteVersion() });
  recompute();
  recomputeSeverities();
  const bootTag = Date.now().toString(36);
  const stopStatusFile = startStatusFile({
    keyDir: path.join(appHome, "data"),
    build: statusWorkbook,
    // 파일 모양(v2) · 데이터 · 시스템 목록 · 다른 사이트 보고 · 날짜(기한 지남 표시) 중 하나라도 바뀌면 새로 만듦
    keyFn: () => {
      const saved = getSavedRev();
      if (!saved) return "";
      const agents = crypto.createHash("sha1").update(JSON.stringify(getAgents())).digest("hex").slice(0, 10);
      return ["v3", sharedMode ? saved : `${bootTag}.${saved}`, systemsRev(), agents, localDay()].join("|");
    }
  });
  const server = app.listen(port, host, () => {
    console.log(`Security Watch v${APP_VERSION}: http://${host}:${port}`);
    if (!["127.0.0.1", "localhost", "::1"].includes(host)) {
      console.warn(`[보안] 대시보드가 ${host}에 열려 있습니다. 대시보드에는 로그인이 없으므로 ALLOWED_HOSTS에 넣은 주소로 접속하는 사람은 누구나 설정을 바꿀 수 있습니다. 다른 서버의 보고만 받으려면 HOST=127.0.0.1로 두고 3단계 보고 전용 포트(AGENT_PORT)를 쓰세요.`);
    }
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
    try { stopStatusFile(); } catch {}
    try { digestTask.stop(); } catch {}
    try { localTask?.stop(); } catch {}
    try { receiver?.close(); } catch {}
    try { task.stop(); } catch {}
    try { flushDb(); } catch {}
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
