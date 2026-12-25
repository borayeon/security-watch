import initSqlJs from "sql.js";
import fs from "node:fs";
import path from "node:path";
import sea from "node:sea";
import { appHome, isSea, writeFileAtomic } from "./paths.js";
import { sharedMode, withLock, fileStamp, actor, pcId, LockBusyError } from "./shared.js";

const dataDir = path.join(appHome, "data");
const dbFile = process.env.DB_FILE ? path.resolve(process.env.DB_FILE) : path.join(dataDir, "security-watch.sqlite");
fs.mkdirSync(path.dirname(dbFile), { recursive: true });

let SQL;
let db;
// 공용 폴더 모드: 내가 바꾼 SQL을 모아 두었다가, 저장할 때 다른 PC가 먼저 저장한 최신 파일에 다시 적용
let pendingOps = [];
let diskStamp = "";      // 마지막으로 읽거나 쓴 DB 파일 상태 (크기·수정 시각)
let diskRev = "";        // 마지막으로 읽거나 쓴 DB의 저장 번호 (.rev 파일 내용)
// Windows는 공유 폴더 파일의 크기·수정 시각을 10초쯤 기억해 두므로, 다른 PC가 막 저장한 것을 못 알아챌 수 있음
// → 저장할 때마다 작은 .rev 파일에 새 번호를 쓰고, 바뀌었는지는 그 내용을 읽어서 판단
const revFile = dbFile + ".rev";
const readRev = () => { try { return fs.readFileSync(revFile, "utf8").trim(); } catch { return ""; } };
const diskChanged = () => readRev() !== diskRev || fileStamp(dbFile) !== diskStamp;
function writeDbFile() {
  writeFileAtomic(dbFile, Buffer.from(db.export()));
  diskRev = `${pcId()}@${Date.now()}.${Math.random().toString(36).slice(2, 8)}`;
  writeFileAtomic(revFile, diskRev);
  diskStamp = fileStamp(dbFile);
}
let dataRev = 0;         // 데이터가 바뀔 때마다 증가 (화면 자동 새로 고침용)
let flushTimer = null;
let refreshing = false;
// 공용 폴더 저장은 몇 MB짜리 파일을 네트워크로 쓰는 일이라, 바뀐 것을 잠시 모았다가 한 번에 저장
const FLUSH_DELAY_MS = Number(process.env.SHARED_FLUSH_MS) || 1500;
function mut(sql, params) {
  db.run(sql, params);
  if (sharedMode) pendingOps.push([sql, params]);
  dataRev++;
}
export const getDataRev = () => dataRev;
// 공용 모드: 모든 PC가 같은 값을 보는 저장 번호 (아직 저장 안 한 변경이 있으면 "")
export const getSavedRev = () => (sharedMode ? (pendingOps.length ? "" : diskRev) : `local:${dataRev}`);
function loadFromDisk() {
  const rev = readRev(), stamp = fileStamp(dbFile);
  applyFile(fs.readFileSync(dbFile), stamp, rev);
}
function applyFile(buf, stamp, rev) {
  const next = new SQL.Database(buf);
  migrate(next); // 예전 버전 PC가 저장한 파일이면 새 칸 추가
  if (pendingOps.length) {
    next.run("BEGIN");
    for (const [sql, params] of pendingOps) {
      try { next.run(sql, params); } catch (err) { console.warn("[SHARED] 변경 다시 적용 실패:", err.message); }
    }
    next.run("COMMIT");
  }
  try { db?.close(); } catch {}
  db = next;
  diskStamp = stamp;
  diskRev = rev;
  dataRev++;
}
// 다른 PC가 DB를 저장했으면 화면을 멈추지 않게 백그라운드로 읽어서 바꿈
export function refreshInBackground() {
  if (!sharedMode || !db || refreshing) return;
  const rev = readRev(), stamp = fileStamp(dbFile);
  if (!stamp || (rev === diskRev && stamp === diskStamp)) return;
  refreshing = true;
  fs.promises.readFile(dbFile).then(buf => {
    // 읽는 사이 다른 PC가 또 저장했거나 그 사이 내가 이미 읽었으면 다음 차례에
    if (readRev() !== rev || (rev === diskRev && stamp === diskStamp)) return;
    applyFile(buf, fileStamp(dbFile), rev);
  }).catch(err => console.warn("[SHARED] 최신 DB 읽기 실패:", err.message))
    .finally(() => { refreshing = false; });
}
// 다른 PC가 DB를 저장했으면 바로 다시 읽음 (잠금 안에서 최신 상태가 꼭 필요할 때만)
export function refreshIfChanged() {
  if (!sharedMode || !db) return false;
  if (!fs.existsSync(dbFile) || !diskChanged()) return false;
  try { loadFromDisk(); return true; }
  catch (err) { console.warn("[SHARED] 최신 DB 읽기 실패:", err.message); return false; }
}
function syncToDisk(waitMs) {
  withLock(() => {
    if (fs.existsSync(dbFile) && diskChanged()) loadFromDisk();
    writeDbFile();
    pendingOps = [];
  }, { waitMs }); // 기다리는 동안 화면이 멈추므로 짧게만 기다리고, 못 하면 잠시 후 다시 저장
}

// 표 만들기 + 예전 파일에 없는 칸 추가 (바꾼 게 있으면 true)
function migrate(d) {
  let changed = false;
  d.run(`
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
  const cols = new Set((d.exec("PRAGMA table_info(posts)")[0]?.values || []).map(r => r[1]));
  if (!cols.has("cves")) changed = true, d.run("ALTER TABLE posts ADD COLUMN cves TEXT DEFAULT '[]'");
  if (!cols.has("extracted_versions")) changed = true, d.run("ALTER TABLE posts ADD COLUMN extracted_versions TEXT DEFAULT '[]'");
  if (!cols.has("detail_fetched_at")) changed = true, d.run("ALTER TABLE posts ADD COLUMN detail_fetched_at TEXT");
  if (!cols.has("action_date")) changed = true, d.run("ALTER TABLE posts ADD COLUMN action_date TEXT");
  if (!cols.has("severity")) changed = true, d.run("ALTER TABLE posts ADD COLUMN severity TEXT DEFAULT ''");
  if (!cols.has("severity_score")) changed = true, d.run("ALTER TABLE posts ADD COLUMN severity_score REAL");
  if (!cols.has("severity_source")) changed = true, d.run("ALTER TABLE posts ADD COLUMN severity_source TEXT DEFAULT ''");
  if (!cols.has("severity_detail")) changed = true, d.run("ALTER TABLE posts ADD COLUMN severity_detail TEXT DEFAULT ''");
  if (!cols.has("status_by")) changed = true, d.run("ALTER TABLE posts ADD COLUMN status_by TEXT");
  if (!cols.has("status_at")) changed = true, d.run("ALTER TABLE posts ADD COLUMN status_at TEXT");
  return changed;
}

export async function initDb() {
  if (!SQL) {
    SQL = await initSqlJs(
      isSea() ? { wasmBinary: new Uint8Array(sea.getRawAsset("sql-wasm.wasm")) } : undefined
    );
  }
  const open = () => (fs.existsSync(dbFile) ? new SQL.Database(fs.readFileSync(dbFile)) : new SQL.Database());
  if (!sharedMode) {
    db = open();
    migrate(db);
    saveDb();
    return;
  }
  // 공용 모드: 잠금 안에서 최신 파일을 읽고, 새 칸 추가처럼 구조가 바뀌었을 때만 저장
  withLock(() => {
    const isNew = !fs.existsSync(dbFile);
    const rev = readRev();
    db = open();
    if (migrate(db) || isNew || !rev) writeDbFile();
    else { diskRev = rev; diskStamp = fileStamp(dbFile); }
  });
  // 몇 초마다 다른 PC의 변경 확인 + 못 한 저장 다시 시도
  setInterval(() => { if (pendingOps.length) saveDb(); else refreshInBackground(); }, 3000).unref();
}

export function saveDb() {
  if (!db) return;
  if (!sharedMode) { writeFileAtomic(dbFile, Buffer.from(db.export())); return; }
  if (!pendingOps.length || flushTimer) return;
  flushTimer = setTimeout(() => { flushTimer = null; flushShared(500); }, FLUSH_DELAY_MS);
}
function flushShared(waitMs) {
  if (!pendingOps.length) return true;
  try { syncToDisk(waitMs); return true; }
  catch (err) {
    // 잠금을 못 얻었거나 쓰기 실패: 변경은 메모리에 두고 잠시 후 다시 저장
    if (!(err instanceof LockBusyError)) console.warn("[SHARED] DB 저장 실패, 다시 시도합니다:", err.message);
    if (!flushTimer) {
      flushTimer = setTimeout(() => { flushTimer = null; flushShared(500); }, 2000);
      flushTimer.unref?.();
    }
    return false;
  }
}
// 끄기 전처럼 모아 둔 변경을 바로 저장해야 할 때
export function flushDb() {
  if (!db) return true;
  if (!sharedMode) { writeFileAtomic(dbFile, Buffer.from(db.export())); return true; }
  clearTimeout(flushTimer); flushTimer = null;
  return flushShared(5000);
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

export function setMeta(key, value, save = true) {
  mut("INSERT INTO app_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [key, String(value)]);
  if (save) saveDb();
}

// 접두어로 시작하는 설정값 목록 [[key, value], ...]
export function listMeta(prefix) {
  const stmt = db.prepare("SELECT key, value FROM app_meta WHERE substr(key, 1, ?) = ?");
  stmt.bind([prefix.length, prefix]);
  const out = [];
  while (stmt.step()) { const r = stmt.getAsObject(); out.push([r.key, r.value]); }
  stmt.free();
  return out;
}
export function deleteMeta(key) { mut("DELETE FROM app_meta WHERE key = ?", [key]); }
export function deleteMetaPrefix(prefix) { mut("DELETE FROM app_meta WHERE substr(key, 1, ?) = ?", [prefix.length, prefix]); }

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
  mut(`INSERT OR IGNORE INTO posts
    (id,title,link,published_at,content,matched_technologies,relevance,status,first_seen_at,cves,extracted_versions,detail_fetched_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
    [post.id, post.title, post.link || "", post.publishedAt || "", post.content || "",
     JSON.stringify(matches), relevance, "미확인", new Date().toISOString(),
     JSON.stringify(post.cves || []), JSON.stringify(post.extractedVersions || []), post.detailFetchedAt || null]);
  saveDb();
}

export function listPostsNeedingDetail(limit = 15) {
  const stmt = db.prepare("SELECT id, title, link, content FROM posts WHERE detail_fetched_at IS NULL AND link IS NOT NULL AND link != '' ORDER BY first_seen_at DESC LIMIT ?");
  stmt.bind([limit]);
  const rows = [];
  while (stmt.step()) rows.push(stmt.getAsObject());
  stmt.free();
  return rows;
}

// 합친 칸이 있는 표를 잘못 읽어 버전이 제품명 칸에 들어간 공지(v1.0.1까지)를 한 번만 다시 읽게 함
export function refetchShiftedTables() {
  if (getMeta("table_refetch") === "1") return 0;
  let n = 0;
  for (const [id, raw] of db.exec("SELECT id, extracted_versions FROM posts WHERE detail_fetched_at IS NOT NULL")[0]?.values || []) {
    let rows = [];
    try { rows = JSON.parse(raw || "[]"); } catch {}
    if (!rows.some(v => /^\d+\.\d/.test(v.product || "")) || rows.some(v => v.source === "msrc")) continue;
    mut("UPDATE posts SET detail_fetched_at = NULL WHERE id = ?", [id]);
    n++;
  }
  setMeta("table_refetch", "1");
  return n;
}

export function updatePostDetail(id, { link, content, cves, extractedVersions, matches }) {
  mut(
    `UPDATE posts SET link = COALESCE(?, link), content = ?, cves = ?, extracted_versions = ?,
      matched_technologies = ?, relevance = ?, detail_fetched_at = ? WHERE id = ?`,
    [link || null, content, JSON.stringify(cves || []), JSON.stringify(extractedVersions || []),
     JSON.stringify(matches || []), matches?.length ? "matched" : "unmatched", new Date().toISOString(), id]
  );
  saveDb();
}

// MS 정기 보안 업데이트 공지 중 MSRC 빌드 번호 보강을 아직 확인하지 않은 것 (최신순)
export function listMsrcPending() {
  const stmt = db.prepare(`SELECT p.id, p.title, p.content, p.published_at, p.extracted_versions FROM posts p
    WHERE p.title LIKE '%정기 보안 업데이트%' AND p.detail_fetched_at IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM app_meta m WHERE m.key = 'msrc_checked:' || p.id)
    ORDER BY p.published_at DESC`);
  const rows = [];
  while (stmt.step()) rows.push(stmt.getAsObject());
  stmt.free();
  return rows;
}

// 공지의 버전 표 교체 (MSRC 보강 행 추가 등)
export function setExtractedVersions(id, rows) {
  mut("UPDATE posts SET extracted_versions = ? WHERE id = ?", [JSON.stringify(rows || []), id]);
  saveDb();
}

export function updateNotified(id) {
  mut("UPDATE posts SET notified_at = ? WHERE id = ?", [new Date().toISOString(), id]);
  saveDb();
}

// 알림 메일에 쓸 공지 1건
export function getAlertPost(id) {
  const stmt = db.prepare("SELECT * FROM posts WHERE id = ?");
  stmt.bind([id]);
  const r = stmt.step() ? stmt.getAsObject() : null;
  stmt.free();
  if (!r) return null;
  const list = (v) => { try { return JSON.parse(v || "[]"); } catch { return []; } };
  return { id: r.id, title: r.title, link: r.link, publishedAt: r.published_at, content: r.content, status: r.status,
    notified: !!r.notified_at, detailed: !!r.detail_fetched_at,
    matches: list(r.matched_technologies), cves: list(r.cves), extracted_versions: list(r.extracted_versions) };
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
  const by = actor();
  mut("UPDATE posts SET status = ?, action_date = ?, status_by = ?, status_at = ? WHERE id = ?",
    [nextStatus, nextDate, by || null, by ? new Date().toISOString() : null, id]);
  if (save) saveDb(); // 여러 건을 한꺼번에 바꿀 때는 마지막에 한 번만 저장
  return { status: nextStatus, action_date: nextDate };
}

// 여러 건을 한 번에 씀. 도중에 실패하면 되돌려서 다음 저장까지 막히지 않게 함
function inTransaction(fn) {
  db.run("BEGIN");
  try { fn(); db.run("COMMIT"); }
  catch (err) { try { db.run("ROLLBACK"); } catch {} throw err; }
}

// 기술 목록이 바뀌면 저장된 모든 공지의 매칭 결과를 다시 계산
export function recomputeMatches(matchFn) {
  // 계산을 모두 마친 뒤에 저장을 시작함 (계산 중 오류로 저장이 반쯤 열린 채 멈추지 않게)
  const rows = (db.exec("SELECT id, title, content FROM posts")[0]?.values || []).map(([id, title, content]) => [id, matchFn(title, content)]);
  inTransaction(() => {
    for (const [id, m] of rows) {
      mut("UPDATE posts SET matched_technologies = ?, relevance = ? WHERE id = ?",
        [JSON.stringify(m), m.length ? "matched" : "unmatched", id]);
    }
  });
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

// NVD에 아직 한 번도 물어보지 않은 CVE
export function unscoredCves(cves = []) {
  if (!cves.length) return [];
  const known = new Set((db.exec("SELECT cve FROM cve_scores")[0]?.values || []).map(r => r[0]));
  return cves.filter(c => !known.has(c));
}

export function upsertCveScore(cve, { score = null, severity = "", version = "", vector = "" } = {}, save = true) {
  mut(`INSERT INTO cve_scores(cve, score, severity, version, vector, fetched_at) VALUES(?,?,?,?,?,?)
    ON CONFLICT(cve) DO UPDATE SET score=excluded.score, severity=excluded.severity, version=excluded.version,
      vector=excluded.vector, fetched_at=excluded.fetched_at`,
    [cve, score, severity || "", version || "", vector || "", new Date().toISOString()]);
  if (save) saveDb();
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
  inTransaction(() => {
    for (const it of items) {
      mut("UPDATE posts SET severity = ?, severity_score = ?, severity_source = ?, severity_detail = ? WHERE id = ?",
        [it.severity || "", it.score ?? null, it.source || "", it.detail || "", it.id]);
    }
  });
  saveDb();
  return items.length;
}
