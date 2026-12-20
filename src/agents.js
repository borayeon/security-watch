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

const sha = (t) => crypto.createHash("sha256").update(String(t)).digest("hex");
// 예전 형식(토큰 원문 저장)을 해시로 바꿔 저장
function migrate(all) {
  let changed = false;
  for (const a of Object.values(all)) {
    if (a.token) { a.tokenHash = sha(a.token); delete a.token; changed = true; }
  }
  if (changed) write(all);
  return all;
}
const load = () => migrate(read());

// 화면용 (비밀값 제외)
export function publicAgent(a) {
  if (!a) return null;
  return { enabled: !!a.tokenHash, issuedAt: a.issuedAt || "", pinnedIp: a.pinnedIp || "", lastReportAt: a.lastReportAt || "",
    lastReport: a.lastReport || null, held: a.held || [], rejected: a.rejected || null };
}
export function getAgents() { return load(); }
export function getAgent(systemId) { return load()[systemId] || null; }

// 토큰 발급(재발급하면 이전 토큰으로 오는 보고는 거부, 고정된 IP도 초기화). 원문은 이때 한 번만 돌려줌
export function issueToken(systemId) {
  const all = load();
  const token = crypto.randomBytes(24).toString("base64url");
  const { pinnedIp, ...rest } = all[systemId] || {};
  all[systemId] = { ...rest, tokenHash: sha(token), issuedAt: new Date().toISOString() };
  write(all);
  return token;
}
export function revokeAgent(systemId) {
  const all = load();
  delete all[systemId];
  write(all);
}

export function systemIdByToken(token) {
  const t = String(token || "");
  if (t.length < 20) return null;
  const want = Buffer.from(sha(t), "hex");
  for (const [sid, a] of Object.entries(load())) {
    if (!a.tokenHash) continue;
    if (crypto.timingSafeEqual(want, Buffer.from(a.tokenHash, "hex"))) return sid;
  }
  return null;
}

// 첫 보고의 IP로 고정. 다른 곳에서 같은 토큰으로 오면 거부 (토큰이 새어 나간 경우 대비)
export function checkSource(systemId, ip) {
  const all = load();
  const a = all[systemId];
  if (!a) return { ok: false };
  if (!a.pinnedIp) { a.pinnedIp = ip; write(all); return { ok: true, pinned: true }; }
  if (a.pinnedIp === ip) return { ok: true };
  a.rejected = { at: new Date().toISOString(), ip, reason: `고정된 IP(${a.pinnedIp})가 아닌 곳에서 보고` };
  write(all);
  return { ok: false, pinnedIp: a.pinnedIp };
}

// 의심스러운 버전 변경(낮아짐, 메이저가 바뀜)은 바로 반영하지 않고 사람이 확인하도록 보류
export function splitSuspicious(rows, compareVersions, parseVersion) {
  const apply = [], held = [];
  for (const r of rows) {
    if (!r.to || r.to === r.from) continue;
    const a = parseVersion(r.from), b = parseVersion(r.to);
    let reason = "";
    if (a && b) {
      if (compareVersions(b, a) < 0) reason = "버전이 낮아짐";
      else if (a[0] !== b[0]) reason = "메이저 버전이 바뀜";
    }
    (reason ? held : apply).push(reason ? { ...r, reason } : r);
  }
  return { apply, held };
}
export function setHeld(systemId, held) {
  const all = load();
  if (!all[systemId]) all[systemId] = {};
  const at = new Date().toISOString();
  all[systemId].held = held.map(h => ({ techId: h.techId, name: h.name, from: h.from, to: h.to, reason: h.reason, at }));
  write(all);
}
export function takeHeld(systemId, techIds) {
  const all = load();
  const a = all[systemId];
  if (!a?.held?.length) return [];
  const pick = new Set(techIds);
  const taken = a.held.filter(h => pick.has(h.techId));
  a.held = a.held.filter(h => !pick.has(h.techId));
  write(all);
  return taken;
}

export function recordReport(systemId, report) {
  const all = load();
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
