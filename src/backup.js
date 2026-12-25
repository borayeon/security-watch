// 백업 파일 하나로 내보내기·가져오기
// 담는 것: 시스템·기술·처리 기록(config/systems.json 전체), 공지별 상태·조치일(data/security-watch.sqlite),
//          화면 설정(data/settings.json) 중 메일 비밀번호를 뺀 나머지
// 메일 비밀번호는 PC(Windows 계정)마다 암호화 키가 달라 다른 PC에서 풀 수 없으므로 넣지 않음
import fs from "node:fs";
import path from "node:path";
import { appHome, writeFileAtomic } from "./paths.js";
import { getSystems, withoutSelf, getDeletedHistory, replaceSystems, isDay } from "./systems.js";
import { listPosts, updateStatus, saveDb, getMeta, setMeta, deleteMeta, deleteMetaPrefix, listMeta } from "./db.js";
import { getSettings, updateSettings } from "./settings.js";

export const BACKUP_FORMAT = 1;
const STATUSES = new Set(["미확인", "확인 중", "조치 필요", "조치 완료", "영향 없음"]);
const PENDING = "pending_state:";
export const backupDir = () => path.join(appHome, "data", "backups");
const nttOf = (link = "") => (String(link).match(/nttId=(\d+)/i) || [])[1] || "";

function localStamp(d = new Date()) {
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

export function buildBackup() {
  const settings = { ...getSettings() };
  if (settings.mail) { const { passEnc, pass, ...mail } = settings.mail; settings.mail = mail; }
  delete settings.webhook; delete settings.webhookSender; // 웹훅 주소에는 토큰이 들어 있음
  const posts = listPosts({ limit: 0 })
    .filter(p => p.status !== "미확인" || p.action_date)
    .map(p => ({ id: p.id, nttId: nttOf(p.link), title: p.title, status: p.status, actionDate: p.action_date || "" }));
  // 새 PC에 아직 공지가 들어오지 않아 적용을 기다리는 상태도 함께 (백업을 다시 옮겨도 잃지 않게)
  const known = new Set(posts.map(p => p.nttId).filter(Boolean));
  for (const [, value] of listMeta(PENDING)) {
    try { const s = JSON.parse(value); if (!known.has(s.nttId)) posts.push(s); } catch {}
  }
  return {
    app: "security-watch",
    format: BACKUP_FORMAT,
    createdAt: new Date().toISOString(),
    systems: getSystems(),
    deletedHistory: getDeletedHistory(),
    postStates: posts,
    settings
  };
}

export function backupSummary(b) {
  const systems = Array.isArray(b?.systems) ? withoutSelf(b.systems) : [];
  return {
    createdAt: b?.createdAt || "",
    systems: systems.length,
    techs: systems.reduce((n, s) => n + (Array.isArray(s.techs) ? s.techs.length : 0), 0),
    postStates: Array.isArray(b?.postStates) ? b.postStates.length : 0
  };
}

function validate(b) {
  if (!b || typeof b !== "object" || b.app !== "security-watch") throw new Error("Security Watch 백업 파일이 아닙니다.");
  if (Number(b.format) > BACKUP_FORMAT) throw new Error("더 새 버전의 프로그램에서 만든 백업입니다. 프로그램을 먼저 업데이트해 주세요.");
  if (!Array.isArray(b.systems)) throw new Error("백업 파일에 시스템 목록이 없습니다.");
  for (const [i, s] of b.systems.entries()) {
    if (!s || typeof s !== "object" || !String(s.name || "").trim()) throw new Error(`${i + 1}번째 시스템의 이름이 비어 있습니다.`);
    if (s.techs !== undefined && !Array.isArray(s.techs)) throw new Error(`[${s.name}] 기술 목록 형식이 올바르지 않습니다.`);
    for (const [j, t] of (s.techs || []).entries()) {
      if (!t || typeof t !== "object" || !String(t.name || "").trim()) throw new Error(`[${s.name}] ${j + 1}번째 기술의 이름이 비어 있습니다.`);
      for (const k of ["aliases", "history", "versionLog"]) if (t[k] !== undefined && !Array.isArray(t[k])) throw new Error(`[${s.name}] ${t.name}의 기록 형식이 올바르지 않습니다.`);
    }
  }
  if (b.postStates !== undefined && !Array.isArray(b.postStates)) throw new Error("공지 상태 형식이 올바르지 않습니다.");
}

// 파일로 저장 (자동 백업, 가져오기 전 안전 백업)
export function saveBackupFile(kind = "auto") {
  const dir = backupDir();
  const now = new Date();
  const name = kind === "auto"
    ? `auto-${localStamp(now)}.json`
    : `${kind}-${localStamp(now)}-${String(now.getHours()).padStart(2, "0")}${String(now.getMinutes()).padStart(2, "0")}${String(now.getSeconds()).padStart(2, "0")}.json`;
  const file = path.join(dir, name);
  writeFileAtomic(file, JSON.stringify(buildBackup(), null, 2), "utf8");
  return file;
}

// 하루 한 번 자동 백업, 최근 keep개만 남김
export function autoBackup({ keep = 14 } = {}) {
  const day = localStamp();
  if (getMeta("last_auto_backup_day") === day) return null;
  const file = saveBackupFile("auto");
  setMeta("last_auto_backup_day", day);
  const autos = fs.readdirSync(backupDir()).filter(f => /^auto-\d{4}-\d{2}-\d{2}\.json$/.test(f)).sort();
  for (const f of autos.slice(0, Math.max(0, autos.length - keep))) {
    try { fs.unlinkSync(path.join(backupDir(), f)); } catch {}
  }
  return file;
}

export function listBackupFiles() {
  try {
    return fs.readdirSync(backupDir()).filter(f => f.endsWith(".json")).sort().reverse()
      .map(f => ({ name: f, size: fs.statSync(path.join(backupDir(), f)).size }));
  } catch { return []; }
}

// 백업 복원: 지금 데이터를 먼저 data/backups/before-restore-*.json에 저장한 뒤 덮어씀
// 공지 상태는 공지 번호(nttId)로 맞추고, 아직 없는 공지는 기억해 두었다가 공지가 들어오면 적용
export function restoreBackup(b) {
  validate(b);
  const safety = saveBackupFile("before-restore");
  try { return { ...applyBackup(b), safety: path.basename(safety) }; }
  catch (err) { throw new Error(`가져오기를 끝내지 못했습니다. 같은 파일을 다시 가져오거나, 가져오기 전 상태인 data/backups/${path.basename(safety)}로 되돌려 주세요. (${err.message})`); }
}
function applyBackup(b) {
  replaceSystems(b.systems.map((s, i) => ({ ...s, id: String(s.id || `sys-${Date.now()}-${i}`), name: String(s.name), techs: (s.techs || []).map((t, j) => ({ ...t, id: String(t.id || `tech-${Date.now()}-${i}-${j}`), name: String(t.name) })) })), b.deletedHistory);

  const posts = listPosts({ limit: 0 });
  const byId = new Map(posts.map(p => [p.id, p]));
  const byNtt = new Map(posts.map(p => [nttOf(p.link), p]).filter(([n]) => n));
  deleteMetaPrefix(PENDING);
  let applied = 0, pending = 0;
  for (const s of b.postStates || []) {
    if (!STATUSES.has(s?.status)) continue;
    const date = isDay(s.actionDate) ? s.actionDate : "";
    const nttId = String(s.nttId || "").replace(/\D/g, "");
    const p = (nttId && byNtt.get(nttId)) || byId.get(String(s.id || ""));
    if (p) { updateStatus(p.id, s.status, date, false); applied++; }
    else if (nttId) {
      setMeta(PENDING + nttId, JSON.stringify({ id: s.id || "", nttId, title: String(s.title || "").slice(0, 200), status: s.status, actionDate: date }), false);
      pending++;
    }
  }
  saveDb();

  if (b.settings && typeof b.settings === "object") {
    const cur = getSettings();
    const next = { ...b.settings };
    // 메일 비밀번호는 이 PC에 저장된 것을 유지
    if (next.mail) next.mail = { ...next.mail, passEnc: cur.mail?.passEnc || "" };
    delete next.webhook; delete next.webhookSender; // Discord 알림도 이 PC의 설정을 유지
    updateSettings(next);
  }
  return { ...backupSummary(b), applied, pending };
}

// 공지가 새로 들어온 뒤 호출: 백업에서 가져왔지만 그때 없던 공지의 상태 적용
export function applyPendingStates() {
  const pend = listMeta(PENDING);
  if (!pend.length) return 0;
  const byNtt = new Map(listPosts({ limit: 0 }).map(p => [nttOf(p.link), p]).filter(([n]) => n));
  let n = 0;
  for (const [key, value] of pend) {
    const p = byNtt.get(key.slice(PENDING.length));
    if (!p) continue;
    try {
      const s = JSON.parse(value);
      updateStatus(p.id, s.status, s.actionDate || "", false);
      n++;
    } catch {}
    deleteMeta(key);
  }
  if (n) saveDb();
  return n;
}
