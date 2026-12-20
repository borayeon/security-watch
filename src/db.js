import initSqlJs from "sql.js";
import fs from "node:fs";
import path from "node:path";
import sea from "node:sea";
import { appHome, isSea, writeFileAtomic } from "./paths.js";

const dataDir = path.join(appHome, "data");
const dbFile = process.env.DB_FILE ? path.resolve(process.env.DB_FILE) : path.join(dataDir, "security-watch.sqlite");
fs.mkdirSync(path.dirname(dbFile), { recursive: true });

let SQL;
let db;

export async function initDb() {
  if (!SQL) {
    SQL = await initSqlJs(
      isSea() ? { wasmBinary: new Uint8Array(sea.getRawAsset("sql-wasm.wasm")) } : undefined
    );
  }
  if (fs.existsSync(dbFile)) {
    db = new SQL.Database(fs.readFileSync(dbFile));
  } else {
    db = new SQL.Database();
  }
  db.run(`
    CREATE TABLE IF NOT EXISTS posts (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      link TEXT,
      published_at TEXT,
      content TEXT,
      matched_technologies TEXT DEFAULT '[]',
      relevance TEXT DEFAULT 'unmatched',
      status TEXT DEFAULT '미확인',
      first_seen_at TEXT NOT NULL,
      notified_at TEXT,
      cves TEXT DEFAULT '[]',
      extracted_versions TEXT DEFAULT '[]',
      detail_fetched_at TEXT,
      action_date TEXT
    );
    CREATE TABLE IF NOT EXISTS app_meta (
      key TEXT PRIMARY KEY,
      value TEXT
    );
    CREATE TABLE IF NOT EXISTS cve_scores (
      cve TEXT PRIMARY KEY,
      score REAL,
      severity TEXT,
      version TEXT,
      vector TEXT,
      fetched_at TEXT NOT NULL
    );
  `);
  const cols = new Set((db.exec("PRAGMA table_info(posts)")[0]?.values || []).map(r => r[1]));
  if (!cols.has("cves")) db.run("ALTER TABLE posts ADD COLUMN cves TEXT DEFAULT '[]'");
  if (!cols.has("extracted_versions")) db.run("ALTER TABLE posts ADD COLUMN extracted_versions TEXT DEFAULT '[]'");
  if (!cols.has("detail_fetched_at")) db.run("ALTER TABLE posts ADD COLUMN detail_fetched_at TEXT");
  if (!cols.has("action_date")) db.run("ALTER TABLE posts ADD COLUMN action_date TEXT");
  if (!cols.has("severity")) db.run("ALTER TABLE posts ADD COLUMN severity TEXT DEFAULT ''");
  if (!cols.has("severity_score")) db.run("ALTER TABLE posts ADD COLUMN severity_score REAL");
  if (!cols.has("severity_source")) db.run("ALTER TABLE posts ADD COLUMN severity_source TEXT DEFAULT ''");
  if (!cols.has("severity_detail")) db.run("ALTER TABLE posts ADD COLUMN severity_detail TEXT DEFAULT ''");
  saveDb();
}

export function saveDb() {
  if (!db) return;
  writeFileAtomic(dbFile, Buffer.from(db.export()));
}

export function getSqliteVersion() {
  if (!db) return "";
  try { return String(db.exec("SELECT sqlite_version()")[0]?.values[0]?.[0] || ""); }
  catch { return ""; }
}

export function getMeta(key) {
  const stmt = db.prepare("SELECT value FROM app_meta WHERE key = ?");
  stmt.bind([key]);
  const value = stmt.step() ? stmt.getAsObject().value : null;
  stmt.free();
  return value;
}

export function setMeta(key, value) {
  db.run("INSERT INTO app_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [key, String(value)]);
  saveDb();
}

export function hasPost(id) {
  const stmt = db.prepare("SELECT 1 FROM posts WHERE id = ?");
  stmt.bind([id]);
  const found = stmt.step();
  stmt.free();
  return found;
}

// KISA 게시글 번호(nttId)로 이미 저장된 공지인지 확인 (RSS·게시판 목록 어느 쪽에서 들어왔든)
export function hasNttId(nttId) {
  const n = String(nttId || "").replace(/\D/g, "");
  if (!n) return false;
  const stmt = db.prepare("SELECT 1 FROM posts WHERE link LIKE ? OR link LIKE ? LIMIT 1");
  stmt.bind([`%nttId=${n}`, `%nttId=${n}&%`]);
  const found = stmt.step();
  stmt.free();
  return found;
}

export function insertPost(post) {
  const matches = post.matches || [];
  const relevance = post.relevance || (matches.length ? "matched" : "unmatched");
  db.run(`INSERT OR IGNORE INTO posts
    (id,title,link,published_at,content,matched_technologies,relevance,status,first_seen_at,cves,extracted_versions,detail_fetched_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
    [post.id, post.title, post.link || "", post.publishedAt || "", post.content || "",
     JSON.stringify(matches), relevance, "미확인", new Date().toISOString(),
     JSON.stringify(post.cves || []), JSON.stringify(post.extractedVersions || []), post.detailFetchedAt || null]);
  saveDb();
}

export function listPostsNeedingDetail(limit = 15) {
  const stmt = db.prepare("SELECT id, title, link, content FROM posts WHERE detail_fetched_at IS NULL AND link IS NOT NULL AND link != '' LIMIT ?");
  stmt.bind([limit]);
  const rows = [];
  while (stmt.step()) rows.push(stmt.getAsObject());
  stmt.free();
  return rows;
}

export function updatePostDetail(id, { link, content, cves, extractedVersions, matches }) {
  db.run(
    `UPDATE posts SET link = COALESCE(?, link), content = ?, cves = ?, extracted_versions = ?,
      matched_technologies = ?, relevance = ?, detail_fetched_at = ? WHERE id = ?`,
    [link || null, content, JSON.stringify(cves || []), JSON.stringify(extractedVersions || []),
     JSON.stringify(matches || []), matches?.length ? "matched" : "unmatched", new Date().toISOString(), id]
  );
  saveDb();
}

export function updateNotified(id) {
  db.run("UPDATE posts SET notified_at = ? WHERE id = ?", [new Date().toISOString(), id]);
  saveDb();
}

function todayLocal() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

export function updateStatus(id, status, actionDate, save = true) {
  const stmt = db.prepare("SELECT status, action_date FROM posts WHERE id = ?");
  stmt.bind([id]);
  const cur = stmt.step() ? stmt.getAsObject() : null;
  stmt.free();
  if (!cur) return null;

  const nextStatus = status ?? cur.status;
  let nextDate = cur.action_date || null;
  if (actionDate !== undefined) {
    nextDate = String(actionDate || "").trim() || null;
  } else if ((nextStatus === "조치 완료" || nextStatus === "영향 없음") && !nextDate) {
    nextDate = todayLocal();
  }
  db.run("UPDATE posts SET status = ?, action_date = ? WHERE id = ?", [nextStatus, nextDate, id]);
  if (save) saveDb(); // 여러 건을 한꺼번에 바꿀 때는 마지막에 한 번만 저장
  return { status: nextStatus, action_date: nextDate };
}

// 기술 목록이 바뀌면 저장된 모든 공지의 매칭 결과를 다시 계산
export function recomputeMatches(matchFn) {
  const rows = db.exec("SELECT id, title, content FROM posts")[0]?.values || [];
  db.run("BEGIN");
  for (const [id, title, content] of rows) {
    const m = matchFn(title, content);
    db.run("UPDATE posts SET matched_technologies = ?, relevance = ? WHERE id = ?",
      [JSON.stringify(m), m.length ? "matched" : "unmatched", id]);
  }
  db.run("COMMIT");
  saveDb();
  return rows.length;
}

// 게시일은 RSS(ISO 시각)와 게시판 목록('YYYY-MM-DD')이 섞여 있어 날짜 10자리로만 비교하고,
// 같은 날짜 안에서는 KISA 게시글 번호(nttId, 클수록 최신) → 수집 시각 순으로 정렬
const POST_ORDER = `substr(COALESCE(NULLIF(published_at, ''), first_seen_at), 1, 10) DESC,
    CAST(CASE WHEN instr(link, 'nttId=') > 0 THEN substr(link, instr(link, 'nttId=') + 6) ELSE '0' END AS INTEGER) DESC,
    first_seen_at DESC`;

const likeEsc = (s) => s.replace(/[\\%_]/g, "\\$&");

export function listPosts({ q = "", relevance = "all", status = "all", severity = "all", limit = 500 } = {}) {
  const conditions = [];
  const params = [];
  // 공백으로 나눈 단어가 모두 (제목 / 본문 / 관련 기술 / CVE) 중 어딘가에 있어야 함, 대소문자 무시
  for (const token of String(q).trim().split(/\s+/).filter(Boolean).slice(0, 8)) {
    const pat = `%${likeEsc(token)}%`;
    conditions.push("(title LIKE ? ESCAPE '\\' OR content LIKE ? ESCAPE '\\' OR matched_technologies LIKE ? ESCAPE '\\' OR cves LIKE ? ESCAPE '\\')");
    params.push(pat, pat, pat, pat);
  }
  if (relevance !== "all") { conditions.push("relevance = ?"); params.push(relevance); }
  if (status !== "all") { conditions.push("status = ?"); params.push(status); }
  if (severity === "none") conditions.push("COALESCE(severity, '') = ''");
  else if (severity !== "all") { conditions.push("severity = ?"); params.push(severity); }
  const limitNum = Number(limit);
  const limitClause = Number.isFinite(limitNum) && limitNum > 0 ? " LIMIT ?" : "";
  if (limitClause) params.push(Math.floor(limitNum));
  const sql = `SELECT * FROM posts ${conditions.length ? "WHERE " + conditions.join(" AND ") : ""}
    ORDER BY ${POST_ORDER}${limitClause}`;
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const rows = [];
  while (stmt.step()) {
    const row = stmt.getAsObject();
    try { row.matched_technologies = JSON.parse(row.matched_technologies || "[]"); } catch { row.matched_technologies = []; }
    try { row.cves = JSON.parse(row.cves || "[]"); } catch { row.cves = []; }
    try { row.extracted_versions = JSON.parse(row.extracted_versions || "[]"); } catch { row.extracted_versions = []; }
    rows.push(row);
  }
  stmt.free();
  return rows;
}

export function getStats() {
  const scalar = (sql) => {
    const result = db.exec(sql);
    return result[0]?.values[0]?.[0] ?? 0;
  };
  return {
    total: scalar("SELECT COUNT(*) FROM posts"),
    related: scalar("SELECT COUNT(*) FROM posts WHERE relevance='matched'"),
    pending: scalar("SELECT COUNT(*) FROM posts WHERE relevance='matched' AND status IN ('미확인','확인 중','조치 필요')"),
    notified: scalar("SELECT COUNT(*) FROM posts WHERE notified_at IS NOT NULL"),
    urgent: scalar("SELECT COUNT(*) FROM posts WHERE relevance='matched' AND status IN ('미확인','확인 중','조치 필요') AND severity IN ('critical','high')")
  };
}

/* ───────── 심각도 (CVSS) ───────── */
const NOT_FOUND_RETRY_MS = 7 * 24 * 3600 * 1000; // NVD에 점수가 아직 없던 CVE는 7일 뒤 다시 조회

export function getCveScores(cves = []) {
  const map = new Map();
  const list = [...new Set(cves)].filter(Boolean);
  for (let i = 0; i < list.length; i += 200) {
    const chunk = list.slice(i, i + 200);
    const stmt = db.prepare(`SELECT cve, score, severity, version, vector FROM cve_scores WHERE cve IN (${chunk.map(() => "?").join(",")})`);
    stmt.bind(chunk);
    while (stmt.step()) {
      const r = stmt.getAsObject();
      if (r.score !== null && r.score !== undefined) map.set(r.cve, r);
    }
    stmt.free();
  }
  return map;
}

export function upsertCveScore(cve, { score = null, severity = "", version = "", vector = "" } = {}) {
  db.run(`INSERT INTO cve_scores(cve, score, severity, version, vector, fetched_at) VALUES(?,?,?,?,?,?)
    ON CONFLICT(cve) DO UPDATE SET score=excluded.score, severity=excluded.severity, version=excluded.version,
      vector=excluded.vector, fetched_at=excluded.fetched_at`,
    [cve, score, severity || "", version || "", vector || "", new Date().toISOString()]);
  saveDb();
}

// 아직 조회하지 않았거나, 점수가 없어서 재조회 시점이 지난 CVE (최근 공지 우선)
export function listCvesWithoutScore(limit = 40) {
  const rows = db.exec(`SELECT cves FROM posts ORDER BY ${POST_ORDER}`)[0]?.values || [];
  const known = new Map();
  for (const [cve, score, fetchedAt] of db.exec("SELECT cve, score, fetched_at FROM cve_scores")[0]?.values || []) {
    known.set(cve, { score, fetchedAt });
  }
  const out = [];
  const seen = new Set();
  const now = Date.now();
  for (const [raw] of rows) {
    let list = [];
    try { list = JSON.parse(raw || "[]"); } catch { list = []; }
    for (const cve of list) {
      if (seen.has(cve)) continue;
      seen.add(cve);
      const k = known.get(cve);
      if (k && (k.score !== null || now - Date.parse(k.fetchedAt) < NOT_FOUND_RETRY_MS)) continue;
      out.push(cve);
      if (out.length >= limit) return out;
    }
  }
  return out;
}

export function listPostsForSeverity() {
  const rows = db.exec("SELECT id, title, content, cves FROM posts")[0]?.values || [];
  return rows.map(([id, title, content, cves]) => {
    let list = [];
    try { list = JSON.parse(cves || "[]"); } catch { list = []; }
    return { id, title, content, cves: list };
  });
}

export function updatePostSeverities(items = []) {
  if (!items.length) return 0;
  db.run("BEGIN");
  for (const it of items) {
    db.run("UPDATE posts SET severity = ?, severity_score = ?, severity_source = ?, severity_detail = ? WHERE id = ?",
      [it.severity || "", it.score ?? null, it.source || "", it.detail || "", it.id]);
  }
  db.run("COMMIT");
  saveDb();
  return items.length;
}
