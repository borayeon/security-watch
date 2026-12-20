// 서버별 버전 자동 보고 에이전트: 시스템마다 보고용 토큰과 마지막 보고 결과를 data/agents.json에 보관
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { appHome, writeFileAtomic } from "./paths.js";

const file = process.env.AGENTS_FILE ? path.resolve(process.env.AGENTS_FILE) : path.join(appHome, "data", "agents.json");

function read() {
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return {}; }
}
function write(all) { writeFileAtomic(file, JSON.stringify(all, null, 2), "utf8"); }

export function getAgents() { return read(); }

export function getAgent(systemId) { return read()[systemId] || null; }

// 토큰 발급(재발급하면 이전 토큰으로 오는 보고는 거부)
export function issueToken(systemId) {
  const all = read();
  const token = crypto.randomBytes(24).toString("base64url");
  all[systemId] = { ...(all[systemId] || {}), token, issuedAt: new Date().toISOString() };
  write(all);
  return token;
}

export function systemIdByToken(token) {
  const t = String(token || "");
  if (t.length < 20) return null;
  const want = crypto.createHash("sha256").update(t).digest();
  for (const [sid, a] of Object.entries(read())) {
    if (!a.token) continue;
    const have = crypto.createHash("sha256").update(a.token).digest();
    if (crypto.timingSafeEqual(want, have)) return sid;
  }
  return null;
}

export function recordReport(systemId, report) {
  const all = read();
  all[systemId] = { ...(all[systemId] || {}), lastReportAt: new Date().toISOString(), lastReport: report };
  write(all);
}

// 시스템 삭제 후 남은 토큰 정리
export function pruneAgents(systemIds) {
  const all = read();
  const keep = new Set(systemIds);
  let changed = false;
  for (const sid of Object.keys(all)) if (!keep.has(sid)) { delete all[sid]; changed = true; }
  if (changed) write(all);
}

// 에이전트 출력(SW|기술|원문)을 기술별 버전으로 변환. pickVersion/versionGuideFor는 public/version-guide.js 규칙
export function parseAgentReport(text, techs, { pickVersion, versionGuideFor }) {
  const byName = new Map(techs.map(t => [String(t.name || "").trim().toLowerCase(), t]));
  const out = new Map();
  for (const line of String(text || "").split(/\r?\n/)) {
    const m = line.match(/^\s*SW\|([^|]+)\|(.*)$/);
    if (!m) continue;
    const t = byName.get(m[1].trim().toLowerCase());
    if (!t) continue;
    const ver = pickVersion(versionGuideFor(t.name), m[2]);
    out.set(t.id, { techId: t.id, name: t.name, from: String(t.currentVersion || ""), to: ver, raw: m[2].trim().slice(0, 200) });
  }
  return [...out.values()];
}
