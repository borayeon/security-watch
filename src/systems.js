import fs from "node:fs";
import path from "node:path";
import sea from "node:sea";
import { appHome, codeRoot, isSea, writeFileAtomic } from "./paths.js";

const file = process.env.SYSTEMS_FILE ? path.resolve(process.env.SYSTEMS_FILE) : path.join(appHome, "config", "systems.json");
const exampleFile = fs.existsSync(path.join(appHome, "config", "systems.example.json"))
  ? path.join(appHome, "config", "systems.example.json")
  : path.join(codeRoot, "config", "systems.example.json");
const str = (v) => String(v ?? "").trim();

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
      return {
        id: str(t.id) || `tech-${Date.now()}-${i}-${j}`,
        name: techName,
        aliases: [...new Set(aliases.map(str).filter(Boolean))],
        currentVersion: str(t.currentVersion),
        targetVersion: str(t.targetVersion),
        advisoryLink: str(t.advisoryLink),
        updatedAt: nextUpdated,
        history
      };
    });
    return { id: str(s.id) || `sys-${Date.now()}-${i}`, name, techs };
  });
  write(out);
  return out;
}

// 업데이트 완료: 현재 버전 ← 업데이트할 버전, 조치 일자(기본 now) 이력 기록
export function completeUpdate(systemId, techId, actionDate) {
  const list = getSystems();
  const tech = list.find(s => s.id === systemId)?.techs.find(t => t.id === techId);
  if (!tech) throw new Error("기술을 찾을 수 없습니다.");
  if (!needsUpdate(tech)) throw new Error("업데이트할 버전이 없습니다.");
  const raw = str(actionDate);
  if (raw && !/^\d{4}-\d{2}-\d{2}$/.test(raw)) throw new Error("조치 일자 형식은 YYYY-MM-DD여야 합니다.");
  const at = raw || new Date().toISOString();
  tech.history = [...(tech.history || []), { from: tech.currentVersion, to: tech.targetVersion, at }];
  tech.currentVersion = tech.targetVersion;
  tech.targetVersion = "";
  tech.updatedAt = at;
  write(list);
  return list;
}
