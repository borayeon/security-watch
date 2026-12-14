import { getSystems } from "./systems.js";
import { autoAliases } from "./aliases.js";

const ascii = (s) => /^[\x00-\x7f]+$/.test(s);
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// 기술명 + 자동 키워드 + 사용자가 추가한 키워드
export function keywords(tech) {
  const list = [tech.name, ...autoAliases(tech.name), ...(tech.aliases || [])]
    .map(x => String(x || "").trim().toLowerCase())
    // 너무 짧은 단어는 오탐 방지를 위해 제외 (영문 3자, 한글 2자 미만)
    .filter(k => ascii(k) ? k.length >= 3 : k.length >= 2);
  return [...new Set(list)];
}

// 영문 키워드는 단어 경계로 비교해 'node'가 다른 단어 일부에 걸리는 오탐을 줄임
export function techMatches(text, tech) {
  const hay = String(text || "").toLowerCase();
  return keywords(tech).some(k => ascii(k)
    ? new RegExp(`(^|[^a-z0-9])${reEsc(k)}($|[^a-z0-9])`).test(hay)
    : hay.includes(k));
}

// 공지 1건과 일치하는 기술 목록 (같은 기술명은 하나로 묶고 시스템/버전을 합침)
export function matchTechnologies(title, content, systems = getSystems()) {
  const text = `${title || ""}\n${content || ""}`;
  const byName = new Map();
  for (const s of systems) {
    for (const t of s.techs || []) {
      if (!techMatches(text, t)) continue;
      const key = t.name.toLowerCase();
      const e = byName.get(key) || { id: key, name: t.name, versions: new Set(), systems: new Set() };
      if (t.currentVersion) e.versions.add(t.currentVersion);
      e.systems.add(s.name);
      byName.set(key, e);
    }
  }
  return [...byName.values()].map(e => ({
    id: e.id, name: e.name, version: [...e.versions].join(", "), environment: [...e.systems].join(", ")
  }));
}
