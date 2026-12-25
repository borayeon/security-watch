import fs from "node:fs";
import path from "node:path";
import sea from "node:sea";
import crypto from "node:crypto";
import { appHome, codeRoot, isSea, writeFileAtomic } from "./paths.js";
import { withLock, actor } from "./shared.js";

const file = process.env.SYSTEMS_FILE ? path.resolve(process.env.SYSTEMS_FILE) : path.join(appHome, "config", "systems.json");
const exampleFile = fs.existsSync(path.join(appHome, "config", "systems.example.json"))
  ? path.join(appHome, "config", "systems.example.json")
  : path.join(codeRoot, "config", "systems.example.json");
// 이름·버전에 줄바꿈 등 제어 문자가 섞이지 않게 (점검 스크립트·CSV·메일에 그대로 들어가므로)
const str = (v) => String(v ?? "").replace(/[\u0000-\u001f\u007f\u0085\u2028\u2029]/g, " ").trim();

export const needsUpdate = (t) => !!str(t.targetVersion) && str(t.targetVersion) !== str(t.currentVersion);

// v1.0.0까지는 이 프로그램 자신을 'sys-self' 시스템으로 목록에 넣었음. 지금은 self.js가 따로 점검하므로 읽을 때 뺌
// (파일에서는 다음 저장 때 빠지고, 버전 기록은 write()가 지운 기술 기록으로 옮김. 사용자가 더 넣거나 이름을 바꾼 기술은 남김)
const OLD_SELF = { "t-self-node": "Node.js", "t-self-express": "Express", "t-self-sqlite": "SQLite", "t-self-nodemailer": "Nodemailer" };
export function withoutSelf(list) {
  if (!Array.isArray(list)) return list;
  return list.flatMap(s => {
    if (s?.id !== "sys-self") return [s];
    const techs = (s.techs || []).filter(t => !t || OLD_SELF[t.id] !== t.name);
    return techs.length ? [{ ...s, techs }] : [];
  });
}

export function getSystems() {
  if (!fs.existsSync(file)) {
    if (fs.existsSync(exampleFile)) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      try { fs.copyFileSync(exampleFile, file, fs.constants.COPYFILE_EXCL); } catch (err) { if (err.code !== "EEXIST") throw err; } // 잠깐 안 보였을 뿐 이미 있으면 그대로 둠
    } else if (isSea()) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      try { fs.writeFileSync(file, sea.getAsset("systems.example.json", "utf8"), { encoding: "utf8", flag: "wx" }); } catch (err) { if (err.code !== "EEXIST") throw err; }
    } else {
      return [];
    }
  }
  const text = fs.readFileSync(file, "utf8");
  const list = withoutSelf(JSON.parse(text));
  remember(text);
  return list;
}

/* ───────── 공용 모드: 동시 편집 합치기 ───────── */
// 파일 내용별 판(rev)을 기억해 두었다가, 화면이 보낸 저장이 어느 판을 고친 것인지 보고
// 그 사이 다른 사람이 바꾼 부분은 살리고 내가 바꾼 부분만 얹음
const snapshots = new Map(); // rev → 파일 내용
let currentRev = "";
const revOf = (text) => crypto.createHash("sha1").update(text).digest("hex").slice(0, 12);
function remember(text) {
  currentRev = revOf(text);
  if (snapshots.has(currentRev)) return;
  snapshots.set(currentRev, text);
  while (snapshots.size > 40) snapshots.delete(snapshots.keys().next().value);
}
export const lastSystemsRev = () => currentRev;
export function systemsRev() {
  try { remember(fs.readFileSync(file, "utf8")); } catch {}
  return currentRev;
}

const SYS_FIELDS = ["name"];
const TECH_FIELDS = ["name", "aliases", "currentVersion", "targetVersion", "advisoryLink", "updatedAt", "versionSource"];
const same = (a, b) => JSON.stringify(a ?? "") === JSON.stringify(b ?? "");
const pickChanged = (fields, mine, base, disk) => {
  const out = { ...disk };
  for (const f of fields) if (!same(mine[f], base[f])) out[f] = mine[f];
  return out;
};
const touched = (fields, mine, base) => fields.some(f => !same(mine[f], base[f]));
// 목록 합치기: 내 순서를 따르고, 남이 새로 추가한 것은 뒤에 붙이고, 내가 지운 것은 빼고,
// 남이 지운 것은 내가 고치지 않았으면 같이 뺌
function mergeList(base, disk, mine, mergeItem, changedByMe) {
  const B = new Map(base.map(x => [x.id, x])), D = new Map(disk.map(x => [x.id, x]));
  const out = [];
  for (const m of mine) {
    const b = B.get(m.id), d = D.get(m.id);
    if (!b) out.push(m);                                  // 내가 새로 추가
    else if (!d) { if (changedByMe(m, b)) out.push(m); }  // 남이 지움 → 내가 고쳤으면 살림
    else out.push(mergeItem(b, d, m));
  }
  const mineIds = new Set(mine.map(x => x.id));
  for (const d of disk) if (!B.has(d.id) && !mineIds.has(d.id)) out.push(d); // 남이 새로 추가
  return out;
}
export function mergeSystems(base, disk, mine) {
  const techChanged = (m, b) => touched(TECH_FIELDS, m, b);
  const sysChanged = (m, b) => touched(SYS_FIELDS, m, b) ||
    (m.techs || []).some(t => { const bt = (b.techs || []).find(x => x.id === t.id); return !bt || techChanged(t, bt); });
  return mergeList(base, disk, mine, (b, d, m) => ({
    ...pickChanged(SYS_FIELDS, m, b, d),
    techs: mergeList(b.techs || [], d.techs || [], m.techs || [], (bt, dt, mt) => ({ ...pickChanged(TECH_FIELDS, mt, bt, dt), id: dt.id }), techChanged)
  }), sysChanged);
}
// 화면 저장: baseRev(화면이 읽은 판)가 지금 파일과 다르면 합친 뒤 저장
// baseList: 저장하는 동안 화면에서 또 고쳤을 때, 바로 앞 저장에 보낸 목록. 그 뒤에 바뀐 칸만 얹음
export function saveSystemsMerged(list, baseRev, baseList) {
  return withLock(() => {
    const disk = getSystems();
    let next = list;
    if (Array.isArray(baseList) && Array.isArray(list)) {
      next = mergeSystems(baseList, disk, list);
    } else if (baseRev && baseRev !== currentRev && snapshots.has(baseRev) && Array.isArray(list)) {
      next = mergeSystems(JSON.parse(snapshots.get(baseRev)), disk, list);
    }
    return saveSystemsRaw(next);
  });
}

// 지운 시스템·기술의 버전 기록은 따로 모아 둠 (현황 엑셀의 '업데이트 기록'에 '(삭제됨)'으로 계속 보임)
const deletedFile = path.join(path.dirname(file), "version-history-deleted.json");
export function getDeletedHistory() {
  try { const v = JSON.parse(fs.readFileSync(deletedFile, "utf8")); return Array.isArray(v) ? v : []; } catch { return []; }
}
function keepDeletedHistory(prevList, nextList) {
  const alive = new Set(nextList.flatMap(s => (s.techs || []).map(t => t.id)));
  const gone = [];
  const at = new Date().toISOString(), user = actor();
  for (const s of prevList) for (const t of s.techs || []) {
    if (alive.has(t.id) || !(t.versionLog || []).length) continue;
    gone.push({ system: s.name, tech: t.name, deletedAt: at, ...(user && { deletedBy: user }), versionLog: t.versionLog });
  }
  if (gone.length) writeFileAtomic(deletedFile, JSON.stringify([...getDeletedHistory(), ...gone], null, 2), "utf8");
}

function write(list) {
  try { if (fs.existsSync(file)) keepDeletedHistory(JSON.parse(fs.readFileSync(file, "utf8")), list); }
  catch (err) { console.warn("[SYSTEMS] 지운 기술의 버전 기록 보관 실패:", err.message); }
  const text = JSON.stringify(list, null, 2);
  writeFileAtomic(file, text, "utf8");
  remember(text);
}

// 백업 복원: 처리 기록·이력까지 그대로 덮어씀 (형식 검사는 backup.js에서)
function replaceSystemsRaw(list, deletedHistory) {
  if (!Array.isArray(list)) throw new Error("시스템 목록은 배열이어야 합니다.");
  write(list);
  // 백업에 든 지운 기술 기록도 합침 (같은 기록은 한 번만)
  if (Array.isArray(deletedHistory) && deletedHistory.length) {
    const cur = getDeletedHistory(), seen = new Set(cur.map(d => JSON.stringify(d)));
    const add = deletedHistory.filter(d => d && typeof d === "object" && !seen.has(JSON.stringify(d)));
    if (add.length) writeFileAtomic(deletedFile, JSON.stringify([...cur, ...add], null, 2), "utf8");
  }
}

function saveSystemsRaw(list) {
  if (!Array.isArray(list)) throw new Error("시스템 목록은 배열이어야 합니다.");
  const prevTechs = new Map(getSystems().flatMap(s => s.techs || []).map(t => [t.id, t]));
  const out = list.map((s, i) => {
    const name = str(s?.name);
    if (!name) throw new Error(`${i + 1}번째 시스템의 이름이 비어 있습니다.`);
    const techs = (Array.isArray(s.techs) ? s.techs : []).map((t, j) => {
      const techName = str(t?.name);
      if (!techName) throw new Error(`[${name}] ${j + 1}번째 기술의 이름이 비어 있습니다.`);
      const prev = prevTechs.get(t.id) || {};
      const aliases = Array.isArray(t.aliases) ? t.aliases : String(t.aliases || "").split(",");
      const nextUpdated = t.updatedAt !== undefined ? str(t.updatedAt) : (prev.updatedAt || "");
      const history = (prev.history || []).map(h => ({ ...h }));
      // 최근 조치일을 수정한 경우 마지막 이력 일자도 함께 갱신
      if (t.updatedAt !== undefined && nextUpdated !== (prev.updatedAt || "") && history.length && nextUpdated) {
        history[history.length - 1].at = nextUpdated;
      }
      const source = ["collect", "import", "agent"].includes(t.versionSource) ? t.versionSource : "manual";
      const versionLog = prev.id
        ? logVersionChange(prev.versionLog, prev.currentVersion, t.currentVersion, source)
        : logVersionChange([], "", t.currentVersion, source);
      return {
        id: str(t.id) || `tech-${Date.now()}-${i}-${j}`,
        name: techName,
        aliases: [...new Set(aliases.map(str).filter(Boolean))],
        currentVersion: str(t.currentVersion),
        targetVersion: str(t.targetVersion),
        advisoryLink: str(t.advisoryLink),
        updatedAt: nextUpdated,
        history,
        versionLog,
        // 시스템·기술별 공지 처리 기록 (서버에서만 변경, 화면 저장으로는 덮어쓰지 않음)
        acks: { ...(prev.acks || {}) },
        // 사용자가 맞다고 확인한 이름 (이름을 바꾸면 지워져 다시 판단함)
        ...(prev.nameOk && prev.nameOk === techName && { nameOk: prev.nameOk })
      };
    });
    return { id: str(s.id) || `sys-${Date.now()}-${i}`, name, techs };
  });
  write(out);
  return out;
}

// 현재 버전 변경 이력 (버전 대장용). 자동 저장으로 입력 중간값이 쌓이지 않도록
// 같은 출처의 변경이 2분 안에 이어지면 하나로 합침
const VLOG_MAX = 1000, VLOG_MERGE_MS = 2 * 60 * 1000;
export function logVersionChange(log, from, to, source, at = new Date().toISOString()) {
  const out = (Array.isArray(log) ? log : []).map(e => ({ ...e }));
  from = str(from); to = str(to);
  if (from === to) return out;
  const last = out.at(-1);
  if (last && last.source === source && source !== "update" && last.to === from &&
      Date.now() - new Date(last.at).getTime() < VLOG_MERGE_MS) {
    last.to = to; last.at = at;
    if (str(last.from) === to) out.pop(); // 원래대로 되돌렸으면 기록 없음
  } else {
    const user = actor();
    out.push({ at, from, to, source, ...(user && { user }) });
  }
  return out.slice(-VLOG_MAX);
}

// 자동 보고 에이전트가 보낸 버전 반영 (updates: [{ techId, to }])
function applyReportedVersionsRaw(systemId, updates, source = "agent") {
  const list = getSystems();
  const sys = list.find(s => s.id === systemId);
  if (!sys) throw new Error("시스템을 찾을 수 없습니다.");
  const applied = [];
  for (const u of updates) {
    const tech = sys.techs?.find(t => t.id === u.techId);
    const to = str(u.to);
    if (!tech || !to || to === str(tech.currentVersion)) continue;
    tech.versionLog = logVersionChange(tech.versionLog, tech.currentVersion, to, source);
    applied.push({ techId: tech.id, name: tech.name, from: str(tech.currentVersion), to });
    tech.currentVersion = to;
  }
  if (applied.length) write(list);
  return applied;
}

// 'YYYY-MM-DD'이면서 달력에 있는 날짜인지 (2026-02-30 같은 값은 안 됨)
export function isDay(v) {
  const m = String(v ?? "").match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return false;
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
  return d.getUTCMonth() === +m[2] - 1 && d.getUTCDate() === +m[3];
}
function findTech(list, systemId, techId) {
  const tech = list.find(s => s.id === systemId)?.techs?.find(t => t.id === techId);
  if (!tech) throw new Error("기술을 찾을 수 없습니다.");
  return tech;
}
function actionAt(actionDate) {
  const raw = str(actionDate);
  if (raw && !isDay(raw)) throw new Error("조치 일자 형식은 YYYY-MM-DD여야 합니다.");
  return raw || new Date().toISOString();
}

// 업데이트 완료: 현재 버전 ← 업데이트할 버전, 이 버전으로 해결되는 공지(ackIds)를 '조치 완료'로 기록
function completeUpdateRaw(systemId, techId, actionDate, target, ackIds = [], prev = {}) {
  const list = getSystems();
  const tech = findTech(list, systemId, techId);
  const to = str(target) || (needsUpdate(tech) ? str(tech.targetVersion) : "");
  if (!to || to === str(tech.currentVersion)) throw new Error("업데이트할 버전이 없습니다.");
  const at = actionAt(actionDate);
  const user = actor();
  const acked = [...new Set(ackIds.map(str).filter(Boolean))].filter(id => !tech.acks?.[id]);
  tech.history = [...(tech.history || []), {
    from: tech.currentVersion, to, at, prevTarget: tech.targetVersion || "", prevUpdatedAt: tech.updatedAt || "", acked, ...(user && { user })
  }];
  tech.acks = { ...(tech.acks || {}) };
  for (const id of acked) tech.acks[id] = { status: "done", at, by: "update", prev: prev[id] || "", ...(user && { user }) };
  tech.versionLog = logVersionChange(tech.versionLog, tech.currentVersion, to, "update");
  // 어떤 공지 때문에 올렸는지 (현황 엑셀에 공지 제목으로 보여 줌)
  const lastLog = tech.versionLog.at(-1);
  if (lastLog?.source === "update" && lastLog.to === to && acked.length) lastLog.notices = acked;
  tech.currentVersion = to;
  tech.targetVersion = "";
  tech.updatedAt = at;
  write(list);
  return { tech, acked };
}

// 마지막 업데이트 완료 되돌리기: 이전 버전 복원 + 그때 정리한 공지 다시 열기
function undoUpdateRaw(systemId, techId) {
  const list = getSystems();
  const tech = findTech(list, systemId, techId);
  const last = (tech.history || []).at(-1);
  if (!last) throw new Error("되돌릴 업데이트 이력이 없습니다.");
  if (str(last.to) !== str(tech.currentVersion)) throw new Error("현재 버전이 마지막 업데이트 이후 바뀌어 되돌릴 수 없습니다.");
  tech.history = tech.history.slice(0, -1);
  tech.versionLog = logVersionChange(tech.versionLog, tech.currentVersion, last.from || "", "undo");
  tech.currentVersion = last.from || "";
  tech.targetVersion = last.prevTarget || "";
  tech.updatedAt = last.prevUpdatedAt ?? (tech.history.at(-1)?.at || "");
  const reopened = (last.acked || []).filter(id => tech.acks?.[id]);
  const removed = {};
  for (const id of reopened) { removed[id] = tech.acks[id].prev || ""; delete tech.acks[id]; }
  write(list);
  return { tech, reopened, removed };
}

// 이 시스템·기술에서만 공지 처리 (status: done=조치 완료, na=영향 없음)
function ackPostsRaw(systemId, techId, postIds, status, actionDate, prev = {}) {
  if (!["done", "na"].includes(status)) throw new Error("허용되지 않은 처리 상태입니다.");
  const list = getSystems();
  const tech = findTech(list, systemId, techId);
  const at = actionAt(actionDate);
  tech.acks = { ...(tech.acks || {}) };
  const ids = [...new Set((postIds || []).map(str).filter(Boolean))];
  const user = actor();
  for (const id of ids) tech.acks[id] = { status, at, by: "manual", prev: prev[id] || "", ...(user && { user }) };
  write(list);
  return ids;
}

// 'KISA 공지 없음'이 나온 기술의 이름이 맞다고 확인 (안전하다는 뜻이 아니라 같은 안내를 다시 하지 않는 것)
function confirmNameRaw(systemId, techId) {
  const list = getSystems();
  const tech = findTech(list, systemId, techId);
  tech.nameOk = tech.name;
  write(list);
}

// 처리 취소 (techId 생략 시 모든 기술에서 해당 공지 처리 기록 제거)
// 반환: { 공지 id: 처리 전 공지 상태 } (취소된 것만)
function unackPostsRaw(systemId, techId, postIds) {
  const list = getSystems();
  const ids = new Set((postIds || []).map(str).filter(Boolean));
  const targets = systemId ? [findTech(list, systemId, techId)] : list.flatMap(s => s.techs || []);
  const removed = {};
  for (const t of targets) for (const id of ids) if (t.acks?.[id]) { removed[id] ||= t.acks[id].prev || ""; delete t.acks[id]; }
  if (Object.keys(removed).length) write(list);
  return removed;
}

// 읽고-고치고-쓰는 작업은 잠금 안에서 (공용 폴더에서 다른 PC와 동시에 저장해도 서로 덮어쓰지 않게)
const locked = (fn) => (...args) => withLock(() => fn(...args));
export const replaceSystems = locked(replaceSystemsRaw);
export const saveSystems = locked(saveSystemsRaw);
export const applyReportedVersions = locked(applyReportedVersionsRaw);
export const completeUpdate = locked(completeUpdateRaw);
export const undoUpdate = locked(undoUpdateRaw);
export const ackPosts = locked(ackPostsRaw);
export const confirmName = locked(confirmNameRaw);
// 지울 처리 기록이 없으면 잠그지 않음 (공지 상태만 바꿀 때마다 불리므로)
export const unackPosts = (systemId, techId, postIds) => {
  const ids = new Set((postIds || []).map(str).filter(Boolean));
  const any = getSystems().filter(s => !systemId || s.id === systemId).flatMap(s => s.techs || [])
    .some(t => (!techId || t.id === techId) && [...ids].some(id => t.acks?.[id]));
  return any || systemId ? withLock(() => unackPostsRaw(systemId, techId, postIds)) : {};
};

