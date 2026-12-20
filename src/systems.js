import fs from "node:fs";
import path from "node:path";
import sea from "node:sea";
import { appHome, codeRoot, isSea, writeFileAtomic } from "./paths.js";

const file = process.env.SYSTEMS_FILE ? path.resolve(process.env.SYSTEMS_FILE) : path.join(appHome, "config", "systems.json");
const exampleFile = fs.existsSync(path.join(appHome, "config", "systems.example.json"))
  ? path.join(appHome, "config", "systems.example.json")
  : path.join(codeRoot, "config", "systems.example.json");
// 이름·버전에 줄바꿈 등 제어 문자가 섞이지 않게 (점검 스크립트·CSV·메일에 그대로 들어가므로)
const str = (v) => String(v ?? "").replace(/[\u0000-\u001f\u007f\u0085\u2028\u2029]/g, " ").trim();

export const needsUpdate = (t) => !!str(t.targetVersion) && str(t.targetVersion) !== str(t.currentVersion);

export function getSystems() {
  if (!fs.existsSync(file)) {
    if (fs.existsSync(exampleFile)) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.copyFileSync(exampleFile, file);
    } else if (isSea()) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, sea.getAsset("systems.example.json", "utf8"), "utf8");
    } else {
      return [];
    }
  }
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function write(list) {
  writeFileAtomic(file, JSON.stringify(list, null, 2), "utf8");
}

export function saveSystems(list) {
  if (!Array.isArray(list)) throw new Error("시스템 목록은 배열이어야 합니다.");
  const prevTechs = new Map(getSystems().flatMap(s => s.techs || []).map(t => [t.id, t]));
  const out = list.map((s, i) => {
    const name = str(s.name);
    if (!name) throw new Error(`${i + 1}번째 시스템의 이름이 비어 있습니다.`);
    const techs = (Array.isArray(s.techs) ? s.techs : []).map((t, j) => {
      const techName = str(t.name);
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
        acks: { ...(prev.acks || {}) }
      };
    });
    return { id: str(s.id) || `sys-${Date.now()}-${i}`, name, techs };
  });
  write(out);
  return out;
}

// 현재 버전 변경 이력 (버전 대장용). 자동 저장으로 입력 중간값이 쌓이지 않도록
// 같은 출처의 변경이 2분 안에 이어지면 하나로 합침
const VLOG_MAX = 100, VLOG_MERGE_MS = 2 * 60 * 1000;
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
    out.push({ at, from, to, source });
  }
  return out.slice(-VLOG_MAX);
}

// 자동 보고 에이전트가 보낸 버전 반영 (updates: [{ techId, to }])
export function applyReportedVersions(systemId, updates, source = "agent") {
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

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
function findTech(list, systemId, techId) {
  const tech = list.find(s => s.id === systemId)?.techs?.find(t => t.id === techId);
  if (!tech) throw new Error("기술을 찾을 수 없습니다.");
  return tech;
}
function actionAt(actionDate) {
  const raw = str(actionDate);
  if (raw && !DATE_RE.test(raw)) throw new Error("조치 일자 형식은 YYYY-MM-DD여야 합니다.");
  return raw || new Date().toISOString();
}

// 업데이트 완료: 현재 버전 ← 업데이트할 버전, 이 버전으로 해결되는 공지(ackIds)를 '조치 완료'로 기록
export function completeUpdate(systemId, techId, actionDate, target, ackIds = [], prev = {}) {
  const list = getSystems();
  const tech = findTech(list, systemId, techId);
  const to = str(target) || (needsUpdate(tech) ? str(tech.targetVersion) : "");
  if (!to || to === str(tech.currentVersion)) throw new Error("업데이트할 버전이 없습니다.");
  const at = actionAt(actionDate);
  const acked = [...new Set(ackIds.map(str).filter(Boolean))].filter(id => !tech.acks?.[id]);
  tech.history = [...(tech.history || []), {
    from: tech.currentVersion, to, at, prevTarget: tech.targetVersion || "", prevUpdatedAt: tech.updatedAt || "", acked
  }];
  tech.acks = { ...(tech.acks || {}) };
  for (const id of acked) tech.acks[id] = { status: "done", at, by: "update", prev: prev[id] || "" };
  tech.versionLog = logVersionChange(tech.versionLog, tech.currentVersion, to, "update");
  tech.currentVersion = to;
  tech.targetVersion = "";
  tech.updatedAt = at;
  write(list);
  return { tech, acked };
}

// 마지막 업데이트 완료 되돌리기: 이전 버전 복원 + 그때 정리한 공지 다시 열기
export function undoUpdate(systemId, techId) {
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
export function ackPosts(systemId, techId, postIds, status, actionDate, prev = {}) {
  if (!["done", "na"].includes(status)) throw new Error("허용되지 않은 처리 상태입니다.");
  const list = getSystems();
  const tech = findTech(list, systemId, techId);
  const at = actionAt(actionDate);
  tech.acks = { ...(tech.acks || {}) };
  const ids = [...new Set((postIds || []).map(str).filter(Boolean))];
  for (const id of ids) tech.acks[id] = { status, at, by: "manual", prev: prev[id] || "" };
  write(list);
  return ids;
}

// 처리 취소 (techId 생략 시 모든 기술에서 해당 공지 처리 기록 제거)
// 반환: { 공지 id: 처리 전 공지 상태 } (취소된 것만)
export function unackPosts(systemId, techId, postIds) {
  const list = getSystems();
  const ids = new Set((postIds || []).map(str).filter(Boolean));
  const targets = systemId ? [findTech(list, systemId, techId)] : list.flatMap(s => s.techs || []);
  const removed = {};
  for (const t of targets) for (const id of ids) if (t.acks?.[id]) { removed[id] ||= t.acks[id].prev || ""; delete t.acks[id]; }
  if (Object.keys(removed).length) write(list);
  return removed;
}

// 'Security Watch' 기본 시스템(sys-self)이 있으면 실행 중인 Node.js / SQLite 버전을 자동 반영
export function syncSelfRuntime({ nodeVersion = process.versions.node, sqliteVersion = "" } = {}) {
  const list = getSystems();
  const self = list.find(s => s.id === "sys-self");
  if (!self) return false;
  let changed = false;
  for (const t of self.techs || []) {
    if (t.id === "t-self-node" && nodeVersion && t.currentVersion !== nodeVersion) {
      t.currentVersion = nodeVersion;
      changed = true;
    }
    if (t.id === "t-self-sqlite" && sqliteVersion && t.currentVersion !== sqliteVersion) {
      t.currentVersion = sqliteVersion;
      changed = true;
    }
  }
  if (changed) write(list);
  return changed;
}
