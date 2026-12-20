// 3단계 전용: 다른 서버의 보고용 토큰 (원문은 저장하지 않고 해시만 보관)
// 이 파일은 receiver.js에서만 import → 1·2단계 실행 파일에는 들어가지 않음
import crypto from "node:crypto";
import { load, write, sha } from "./agents.js";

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

