import "./env.js";
import express from "express";
import cron from "node-cron";
import fs from "node:fs";
import path from "node:path";
import sea from "node:sea";
import { initDb, saveDb, listPosts, getStats, updateStatus, recomputeMatches, getMeta, setMeta } from "./db.js";
import { matchTechnologies, techMatches } from "./matcher.js";
import { getSystems, saveSystems, completeUpdate, needsUpdate } from "./systems.js";
import { collectKisa } from "./collector.js";
import { getTechCatalog, syncKisaCatalog, hasArchive, parseSystemText } from "./catalog.js";
import { appHome, codeRoot, isSea } from "./paths.js";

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

// 시스템 > 기술 목록 + 기술별 이슈(업데이트 필요, 미처리 관련 공지)
function overview() {
  const posts = listPosts({ relevance: "matched", limit: 0 }).filter(p => OPEN.has(p.status));
  return getSystems().map(s => {
    const techs = (s.techs || []).map(t => {
      const related = posts
        .filter(p => techMatches(`${p.title}\n${p.content}`, t))
        .map(({ id, title, link, published_at, status, action_date, cves, extracted_versions }) => ({
          id, title, link, published_at, status, action_date: action_date || "",
          cves: (cves || []).slice(0, 6),
          versionHints: hintForTech(t, extracted_versions)
        }));
      const update = needsUpdate(t);
      return { ...t, needsUpdate: update, posts: related, issue: update || related.length > 0 };
    });
    return { ...s, techs, issueCount: techs.filter(t => t.issue).length };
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
    ["/style.css", { key: "public/style.css", type: "text/css; charset=utf-8" }]
  ]);
  app.get(["/", "/index.html", "/app.js", "/style.css"], (req, res, next) => {
    const entry = seaAssets.get(req.path);
    if (!entry) return next();
    res.type(entry.type).send(Buffer.from(sea.getRawAsset(entry.key)));
  });
}

let collecting = false;
let lastError = null; // { at, message }
async function runCollection() {
  if (collecting) return { skipped: true };
  collecting = true;
  try {
    const result = await collectKisa();
    setMeta("last_collect_at", new Date().toISOString());
    lastError = null;
    return result;
  } catch (error) {
    lastError = { at: new Date().toISOString(), message: error.message };
    throw error;
  } finally { collecting = false; }
}

app.get("/api/health", (_req, res) => res.json({
  ok: true,
  collecting,
  lastCollectAt: getMeta("last_collect_at") || "",
  lastErrorAt: lastError?.at || "",
  lastError: lastError?.message || ""
}));
app.get("/api/stats", (_req, res) => res.json(getStats()));
app.get("/api/posts", (req, res) => {
  res.json(listPosts({
    q: String(req.query.q || ""),
    relevance: String(req.query.relevance || "all"),
    status: String(req.query.status || "all")
  }));
});
app.patch("/api/posts/:id/status", (req, res) => {
  const { status, actionDate } = req.body || {};
  if (status !== undefined && !STATUSES.includes(status)) return res.status(400).json({ error: "허용되지 않은 상태입니다." });
  if (actionDate !== undefined && actionDate !== "" && !/^\d{4}-\d{2}-\d{2}$/.test(String(actionDate))) {
    return res.status(400).json({ error: "조치 일자 형식은 YYYY-MM-DD여야 합니다." });
  }
  const updated = updateStatus(req.params.id, status, actionDate);
  if (!updated) return res.status(404).json({ error: "공지를 찾을 수 없습니다." });
  res.json({ ok: true, ...updated });
});

app.get("/api/systems", (_req, res) => res.json(overview()));
app.put("/api/systems", (req, res) => {
  try { saveSystems(req.body); recompute(); res.json(overview()); }
  catch (error) { res.status(400).json({ error: error.message }); }
});
app.post("/api/systems/:sid/techs/:tid/complete", (req, res) => {
  try { completeUpdate(req.params.sid, req.params.tid, req.body?.actionDate); recompute(); res.json(overview()); }
  catch (error) { res.status(400).json({ error: error.message }); }
});

app.post("/api/collect", async (_req, res) => {
  try { res.json(await runCollection()); }
  catch (error) { console.error("[RSS]", error); res.status(502).json({ error: error.message }); }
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
  recompute();
  const server = app.listen(port, host, () => {
    console.log(`Security Watch: http://${host}:${port}`);
    console.log(`RSS 주기: ${process.env.POLL_CRON || "*/15 * * * *"}`);
    runCollection().catch(error => console.error("[RSS] 최초 수집 실패:", error.message));
    if (!hasArchive()) syncKisaCatalog(15).catch(err => console.warn("[CATALOG] 초기 동기화 실패:", err.message));
  });
  server.on("error", (err) => {
    console.error(`[BOOT] 서버 리스닝 실패 (${host}:${port}):`, err.message);
    process.exit(1);
  });

  const task = cron.schedule(process.env.POLL_CRON || "*/15 * * * *", () => {
    runCollection().catch(error => console.error("[RSS] 정기 수집 실패:", error.message));
  });

  const shutdown = () => {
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
