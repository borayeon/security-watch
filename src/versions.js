import { techMatches, keywords } from "./matcher.js";
import { GENERIC_KEYWORDS } from "./aliases.js";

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

// 버전 표에서 이 기술의 행: 제품명이 기술과 일치하는 행
// 기술명 전체(예: 'SQL Server 2022')가 그대로 들어간 행이 있으면 그 행만 사용
// ('sql server' 자동 키워드로 SQL Server 2017·2019 행까지 섞이지 않게)
// 'microsoft', 'windows' 같은 일반 단어만으로는 제품 행을 이 기술의 행으로 보지 않음
// (예: .NET Framework에 'microsoft' 키워드가 있으면 'Microsoft SQL Server 2017' 행의 빌드 번호를 권하게 됨)
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
function specificHit(tech, product) {
  return keywords(tech).some(k => !GENERIC_KEYWORDS.has(k) &&
    new RegExp(`(^|[^a-z0-9])${reEsc(k)}(?=$|[^a-z0-9])`).test(product));
}
// 기술 이름에서 에디션 단어를 뺀 핵심 이름 (Windows 11 Pro → windows 11, Windows Server 2025 Datacenter → windows server 2025)
const EDITION_WORD = /\s+(pro|professional|enterprise|home|education|standard|datacenter|essentials|ltsc|core)$/;
function coreName(tech) {
  let n = String(tech?.name || "").trim().toLowerCase();
  while (EDITION_WORD.test(n)) n = n.replace(EDITION_WORD, "");
  return n;
}
// 괄호 안(지원 플랫폼 표기)에서만 기술 이름이 걸린 행인지
// 예: NVIDIA 'Virtual GPU Manager (Azure Local, Windows Server)'는 NVIDIA 제품이라 Windows Server 버전이 아님
//     MS 'Microsoft IIS (Windows Server 2025)'는 OS 빌드 번호 표라 Windows Server 2025 행으로 씀
function onlyInQualifier(tech, prod) {
  const head = prod.replace(/\([^)]*\)/g, " ").replace(/\s+/g, " ").trim();
  return !(head && techMatches(head, tech) && specificHit(tech, head));
}
function productRows(tech, rows) {
  const core = coreName(tech);
  const coreRe = core ? new RegExp(`(^|[^a-z0-9])${reEsc(core)}(?=$|[^a-z0-9])`) : null;
  const hits = rows.filter(v => {
    const prod = String(v.product || "").trim().toLowerCase();
    if (!prod || !techMatches(prod, tech) || !specificHit(tech, prod)) return false;
    // 괄호 안에서만 걸렸으면 괄호 안에 기술의 정확한 이름(에디션 제외)이 있을 때만 사용
    return !onlyInQualifier(tech, prod) || (coreRe && coreRe.test(prod));
  });
  // MS 표의 Hotpatch 행은 Hotpatch를 쓰는 서버용 빌드: 일반 행이 있으면 기술 이름에 hotpatch가 없을 때 뺌
  const wantsHotpatch = keywords(tech).some(k => /hotpatch/.test(k)) || /hotpatch/i.test(String(tech?.name || ""));
  if (!wantsHotpatch) {
    const isHot = (v) => /hotpatch/i.test(String(v.product || "")) && !/hotpatchs*포함/i.test(String(v.product || ""));
    if (hits.some(v => !isHot(v))) for (let i = hits.length - 1; i >= 0; i--) if (isHot(hits[i])) hits.splice(i, 1);
  }
  const name = String(tech?.name || "").trim().toLowerCase();
  if (!name) return hits;
  const re = new RegExp(`(^|[^a-z0-9])${reEsc(name)}(?=$|[^a-z0-9])`);
  const exact = hits.filter(v => re.test(String(v.product).toLowerCase()));
  return exact.length ? exact : hits;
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
    const hits = productRows(tech, named);
    const use = hits.length ? hits : (named.length ? [] : rows);
    for (const v of use) {
      for (const ver of versionsIn(v.fixed)) candidates.push({ ver, post: p.id, affected: v.affected, fixed: v.fixed });
    }
  }
  if (!candidates.length) return null;
  const pick = (list, highest) => list.sort((a, b) => compareVersions(a.ver, b.ver) * (highest ? -1 : 1))[0];
  // 해결 버전 칸에 KB 번호가 있으면 함께 (예: '16.0.1230.4 (KB5136059)') → 화면에서 업데이트 받는 곳 바로 연결
  const out = (c) => {
    const kb = (String(c.fixed || "").match(/\bKB\s?(\d{6,8})\b/i) || [])[1];
    return kb ? { ver: c.ver, post: c.post, kb } : { ver: c.ver, post: c.post };
  };
  if (!cur) return out(pick(candidates, true));
  // 공지마다 필요한 해결 버전을 구한 뒤, 그중 가장 높은 버전 (모든 공지를 한 번에 해결)
  const byPost = new Map();
  for (const c of candidates) byPost.set(c.post, [...(byPost.get(c.post) || []), c]);
  const results = [...byPost.values()].map(list => targetForPost(cur, list)).filter(Boolean);
  const needed = results.filter(r => r.ver);
  if (needed.length) return out(pick(needed, true));
  return results.length ? { ver: "", post: "", patched: true } : null;
}

// 영향 버전 칸("25.0.0 이상 26.15.0 미만", "22.24.0 미만", "1.23.3" 등)에 현재 버전이 들어가는지
// true / false, 해석할 수 없으면 null
export function inAffectedRange(cur, affected) {
  const txt = String(affected ?? "").trim();
  if (!txt || !cur?.length) return null;
  const V = String.raw`v?(\d+(?:\.\d+)*)`;
  const lo = txt.match(new RegExp(`${V}\\s*(이상|초과)`));
  const hi = txt.match(new RegExp(`${V}\\s*(미만|이하)`));
  const tilde = txt.match(new RegExp(`^${V}\\s*[~～]\\s*${V}$`));
  if (tilde) {
    const a = parseVersion(tilde[1]), b = parseVersion(tilde[2]);
    if (!isCompatibleVersion(cur, a)) return null;
    return compareVersions(cur, a) >= 0 && compareVersions(cur, b) <= 0;
  }
  if (!lo && !hi) {
    if (!new RegExp(`^${V}$`).test(txt)) return null;
    return compareVersions(cur, parseVersion(txt)) === 0;
  }
  for (const [m, isLo] of [[lo, true], [hi, false]]) {
    if (!m) continue;
    const v = parseVersion(m[1]);
    if (!isCompatibleVersion(cur, v)) return null;
    const c = compareVersions(cur, v);
    if (isLo && (m[2] === "이상" ? c < 0 : c <= 0)) return false;
    if (!isLo && (m[2] === "미만" ? c >= 0 : c > 0)) return false;
  }
  return true;
}

// 여러 행의 영향 범위 판정. 공지 표가 계열(메이저)별로 'X 미만'만 적어 둔 경우
// (예: Node.js 22.23.4 미만 / 24.22.1 미만 / 26.12.1 미만) 다른 계열의 'X 미만' 행은 현재 버전에 적용하지 않음
// → 22.24.0 사용 중일 때 '24.22.1 미만'을 근거로 취약하다고 하거나 24.x로 올리라고 하지 않음
const UPPER_ONLY = /(미만|이하)/;
function majorOf(txt) { const m = String(txt || "").match(/(\d+)(?:\.\d+)*/); return m ? Number(m[1]) : null; }
export function rangesFor(cur, affectedList) {
  const rs = affectedList.map(a => inAffectedRange(cur, a));
  const majors = new Set(affectedList.flatMap(a => [...String(a || "").matchAll(/(\d+)(?:\.\d+)+/g)].map(m => Number(m[1]))));
  if (majors.size < 2 || !cur?.length) return rs;
  return rs.map((r, i) => {
    const a = String(affectedList[i] || "");
    const upperOnly = r === true && UPPER_ONLY.test(a) && !/(이상|초과|[~～])/.test(a);
    return upperOnly && majorOf(a) !== cur[0] ? false : r;
  });
}

// 공지 1건의 해결 버전 후보 중 현재 버전에 맞는 것
function targetForPost(cur, candidates) {
  const pick = (list) => list.sort((a, b) => compareVersions(a.ver, b.ver))[0];
  let comparable = candidates.filter(c => isCompatibleVersion(cur, parseVersion(c.ver)));
  if (!comparable.length) return null;
  // 영향 버전 범위가 적혀 있으면 현재 버전이 들어가는 행만 사용
  // (Node.js 22.x 사용 중인데 '26.0.0 이상 26.15.1 미만'만 있는 공지 → 26.15.1을 권하지 않음)
  const rs = rangesFor(cur, comparable.map(c => c.affected));
  const ranged = comparable.map((c, i) => ({ c, r: rs[i] }));
  if (ranged.some(x => x.r === true)) comparable = ranged.filter(x => x.r === true).map(x => x.c);
  else if (ranged.every(x => x.r === false)) return { ver: "", post: "", patched: true };
  else comparable = ranged.filter(x => x.r !== false).map(x => x.c);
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

// KISA 공지 표에 이 기술의 해결 버전이 어떤 형식으로 적혀 있는지 (현재 버전 입력 안내용)
// posts: 최신순 공지 목록. 반환: { examples: [{ ver, product, date }], kind, parts }
//  kind: "year"(연도) | "build"(OS 빌드 번호, 예: 20348.4294) | "version"(일반 버전) | ""(정보 없음)
//  parts: 일반 버전의 최소 자리 수 (예: 22.24.0 → 3)
export function versionKind(v) {
  const a = Array.isArray(v) ? v : parseVersion(v);
  if (!a?.length) return "";
  if (isYearVersion(a)) return "year";
  return a[0] >= 1000 ? "build" : "version";
}
export function kisaVersionExamples(tech, posts = [], max = 4) {
  const seen = new Set();
  const examples = [];
  for (const p of posts) {
    for (const v of productRows(tech, p.extracted_versions || [])) {
      for (const ver of versionsIn(v.fixed)) {
        if (seen.has(ver)) continue;
        seen.add(ver);
        examples.push({ ver, product: String(v.product).trim(), date: String(p.published_at || "").slice(0, 10) });
      }
    }
    if (examples.length >= max * 3) break;
  }
  const kinds = examples.map(e => versionKind(e.ver)).filter(Boolean);
  const count = (k) => kinds.filter(x => x === k).length;
  const kind = ["version", "build", "year"].sort((a, b) => count(b) - count(a))[0];
  const main = examples.filter(e => versionKind(e.ver) === kind);
  const lens = main.map(e => parseVersion(e.ver).length);
  // 제품 계열마다 자리 수가 다를 수 있어(NGINX 1.30.7 / NGINX Plus 37.3.0.1) 가장 짧은 자리 수를 기준으로 안내
  const parts = lens.length ? Math.min(...lens) : 0;
  return { examples: main.slice(0, max), kind: kinds.length ? kind : "", parts };
}

// 공지 1건이 이 기술(현재 버전)에 실제로 해당하는지 판정
// 반환: { verdict: "vulnerable" | "safe" | "unknown", reason, fixed }
//  - 공지 표의 영향 버전 범위에 현재 버전이 들어가면 취약
//  - 범위 밖이거나 해결 버전 이상을 쓰고 있으면 해당 없음
//  - 현재 버전이 없거나 공지에 이 제품의 버전 정보가 없으면 확인 필요
export function impactVerdict(tech, post) {
  const curTxt = String(tech?.currentVersion || "").trim();
  const cur = parseVersion(curTxt);
  if (!cur) return { verdict: "unknown", reason: "현재 버전이 입력되지 않았습니다.", fixed: "" };
  const rows = post?.extracted_versions || [];
  const named = rows.filter(v => String(v.product || "").trim());
  const hits = productRows(tech, named);
  const use = hits.length ? hits : (named.length ? [] : rows);
  if (!use.length) return { verdict: "unknown", reason: "공지에 이 제품의 영향 버전 정보가 없습니다. 원문을 확인해 주세요.", fixed: "" };
  const label = (v) => `${v.product ? v.product + " " : ""}${v.affected || ""}`.trim();
  const rs = rangesFor(cur, use.map(v => v.affected));
  const inRange = use.find((v, i) => rs[i] === true);
  if (inRange) {
    return { verdict: "vulnerable", reason: `${curTxt}은(는) 영향 범위(${label(inRange)})에 포함됩니다.`, fixed: String(inRange.fixed || "") };
  }
  const t = autoTargetVersion(tech, [{ ...post, extracted_versions: use }]);
  if (t?.ver) return { verdict: "vulnerable", reason: `해결 버전 ${t.ver}보다 낮은 ${curTxt}을(를) 사용 중입니다.`, fixed: t.ver };
  if (t?.patched) return { verdict: "safe", reason: `${curTxt}은(는) 영향 범위 밖이거나 이미 해결 버전 이상입니다.`, fixed: "" };
  if (rs.every(r => r === false)) {
    return { verdict: "safe", reason: `${curTxt}은(는) 공지의 영향 범위에 포함되지 않습니다.`, fixed: "" };
  }
  return { verdict: "unknown", reason: "공지의 버전 표기와 현재 버전을 비교할 수 없습니다. 원문을 확인해 주세요.", fixed: "" };
}
