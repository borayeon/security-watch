import { techMatches } from "./matcher.js";

// 버전 문자열 처리: "1.26.3", "16.5", "v2.4.62", "17.0.1-1" 등
const VER_RE = /\bv?(\d+(?:\.\d+){1,3})(?:[-_.]?[a-z]*\d*)?\b/gi;

export function parseVersion(s) {
  const m = String(s ?? "").match(/\d+(?:\.\d+)*/);
  return m ? m[0].split(".").map(Number) : null;
}

export function compareVersions(a, b) {
  const x = Array.isArray(a) ? a : parseVersion(a) || [];
  const y = Array.isArray(b) ? b : parseVersion(b) || [];
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

// "1.26.3, 1.27.4 이상" 같은 해결 버전 칸에서 버전 후보만 뽑기 (날짜·CVE 번호 제외)
export function versionsIn(text) {
  const out = [];
  const src = String(text ?? "").replace(/CVE-\d{4}-\d+/gi, " ").replace(/\d{4}[.-]\d{1,2}[.-]\d{1,2}/g, " ");
  for (const m of src.matchAll(VER_RE)) out.push(m[1]);
  return [...new Set(out)];
}

function isYearVersion(arr) {
  return Array.isArray(arr) && arr.length === 1 && arr[0] >= 1990 && arr[0] <= 2099;
}

function isCompatibleVersion(cur, cand) {
  if (!cur?.length || !cand?.length) return false;
  // 연도 단독 표기(예: Windows Server 2022)는 빌드 번호(14393.9784, 9600.22123 등)와 비교하지 않음
  if (isYearVersion(cur)) return isYearVersion(cand) && cand[0] === cur[0];
  if (isYearVersion(cand)) return false;
  // 일반 버전(<1000)과 OS 빌드 번호 체계(>=1000) 혼용 방지
  const curBuild = cur[0] >= 1000;
  const candBuild = cand[0] >= 1000;
  if (curBuild !== candBuild) return false;
  // 빌드 번호 체계끼리는 메이저 빌드(예: 20348 vs 14393)가 같아야 같은 세대
  if (curBuild && cur[0] !== cand[0]) return false;
  return true;
}

// 공지의 추출 버전 표(extracted_versions)로 기술의 '업데이트할 버전' 자동 계산
// - 제품명이 기술과 일치하는 행만 사용 (제품명이 비어 있는 표만 있으면 전체 사용)
// - 현재 버전과 비교 가능한 체계의 후보만 사용 (연도 표기 vs 빌드 번호 혼용 제외)
// - 현재 버전과 앞자리가 가장 많이 같은 계열의 해결 버전 중, 현재보다 높은 가장 낮은 버전
// - 같은 계열이 없으면 현재보다 높은 버전 중 가장 낮은 것, 현재 버전이 없으면 가장 높은 것
// - 공지가 여러 건이면 공지별로 구한 버전 중 가장 높은 것 (16.5, 16.16 → 16.16이어야 둘 다 해결)
// 반환: null(정보 없음) | { ver, post } | { patched: true }
export function autoTargetVersion(tech, posts = []) {
  const cur = parseVersion(tech.currentVersion);
  const candidates = [];
  for (const p of posts) {
    const rows = p.extracted_versions || [];
    const named = rows.filter(v => String(v.product || "").trim());
    const hits = named.filter(v => techMatches(String(v.product).toLowerCase(), tech));
    const use = hits.length ? hits : (named.length ? [] : rows);
    for (const v of use) {
      for (const ver of versionsIn(v.fixed)) candidates.push({ ver, post: p.id });
    }
  }
  if (!candidates.length) return null;
  const pick = (list, highest) => list.sort((a, b) => compareVersions(a.ver, b.ver) * (highest ? -1 : 1))[0];
  if (!cur) return pick(candidates, true);
  // 공지마다 필요한 해결 버전을 구한 뒤, 그중 가장 높은 버전 (모든 공지를 한 번에 해결)
  const byPost = new Map();
  for (const c of candidates) byPost.set(c.post, [...(byPost.get(c.post) || []), c]);
  const results = [...byPost.values()].map(list => targetForPost(cur, list)).filter(Boolean);
  const needed = results.filter(r => r.ver);
  if (needed.length) return pick(needed, true);
  return results.length ? { ver: "", post: "", patched: true } : null;
}

// 공지 1건의 해결 버전 후보 중 현재 버전에 맞는 것
function targetForPost(cur, candidates) {
  const pick = (list) => list.sort((a, b) => compareVersions(a.ver, b.ver))[0];
  const comparable = candidates.filter(c => isCompatibleVersion(cur, parseVersion(c.ver)));
  if (!comparable.length) return null;
  // 현재 버전과 가장 가까운 계열의 해결 버전만 사용
  // (PostgreSQL 16.x 사용 중이면 17.x 권고 안 함, nginx 1.26.x 사용 중이면 1.27.x 권고 안 함)
  const shared = (v) => { const x = parseVersion(v); let n = 0; while (n < x.length && n < cur.length && x[n] === cur[n]) n++; return n; };
  const best = Math.max(...comparable.map(c => shared(c.ver)));
  const pool = best > 0 ? comparable.filter(c => shared(c.ver) === best) : comparable;
  const higher = pool.filter(c => compareVersions(c.ver, cur) > 0);
  // 해결 버전이 있지만 모두 현재 버전 이하 → 이미 조치된 상태
  if (!higher.length) return { ver: "", post: "", patched: true };
  return pick(higher);
}
