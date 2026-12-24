// 제품 단계(에디션): .env EDITION=1|2|3 (기본 1)
//  1 단독      : KISA 공지 알림 + 시스템 직접 입력 + 메일 수신
//  2 사이트별  : 1 + 설치된 PC가 자기 버전을 매일 직접 점검 (네트워크로 아무것도 받지 않음)
//  3 중앙 수집 : 2 + 다른 서버의 버전 보고 수신 (AGENT_RECEIVER=on 일 때만, 보고 전용 포트)
// 단계별 실행 파일은 빌드할 때 __SW_EDITION__이 숫자로 박힘 → .env로 바꿀 수 없음
// 소스로 실행할 때(개발)만 .env의 EDITION을 따름 (기본 1)
const built = typeof __SW_EDITION__ !== "undefined" ? __SW_EDITION__ : null;
const n = built ?? Number(String(process.env.EDITION || "1").trim());
export const EDITION = [1, 2, 3].includes(n) ? n : 1;
export const BUILT_EDITION = built;
// 프로그램 버전: exe는 빌드할 때 package.json의 version이 박힘, 소스로 실행하면 package.json에서 읽음
import fs from "node:fs";
import path from "node:path";
import { codeRoot } from "./paths.js";
export const APP_VERSION = typeof __SW_VERSION__ !== "undefined" ? __SW_VERSION__
  : (() => { try { return JSON.parse(fs.readFileSync(path.join(codeRoot, "package.json"), "utf8")).version; } catch { return ""; } })();
// 빌드 시각: 공개 전 시험판은 번호가 같으므로 어느 빌드인지 이것으로 구별 (소스로 실행하면 빈 값)
export const APP_BUILD = typeof __SW_BUILD__ !== "undefined" ? __SW_BUILD__ : "";
export const EDITION_NAME = { 1: "단독", 2: "사이트별", 3: "중앙 수집" }[EDITION];

const on = (v) => ["on", "true", "1", "yes"].includes(String(v || "").trim().toLowerCase());
export const features = {
  localCheck: EDITION >= 2,
  receiver: EDITION >= 3 && on(process.env.AGENT_RECEIVER),
  receiverRequested: EDITION >= 3
};
export const AGENT_PORT = Number(process.env.AGENT_PORT || 3081);
export const AGENT_HOST = process.env.AGENT_HOST || "0.0.0.0";

// 허용 IP: "10.0.0.5, 192.168.0.0/24" (IPv4 CIDR 지원). 비어 있으면 모두 허용(토큰·첫 IP 고정으로 확인)
export function parseAllowList(text = process.env.AGENT_ALLOW_IPS) {
  return String(text || "").split(",").map(s => s.trim()).filter(Boolean);
}
const ip4 = (s) => { const p = String(s).split(".").map(Number); return p.length === 4 && p.every(x => Number.isInteger(x) && x >= 0 && x <= 255) ? ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3] : null; };
export function normalizeIp(ip) { return String(ip || "").replace(/^::ffff:/, ""); }
export function ipAllowed(ip, list = parseAllowList()) {
  if (!list.length) return true;
  const addr = normalizeIp(ip);
  for (const rule of list) {
    if (!rule.includes("/")) { if (normalizeIp(rule) === addr) return true; continue; }
    const [base, bitsTxt] = rule.split("/");
    const bits = Number(bitsTxt), a = ip4(addr), b = ip4(base);
    if (a === null || b === null || !(bits >= 0 && bits <= 32)) continue;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    if (((a & mask) >>> 0) === ((b & mask) >>> 0)) return true;
  }
  return false;
}
