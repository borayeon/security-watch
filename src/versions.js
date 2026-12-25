import { techMatches, keywords, hit, lookups, startsCell, effectiveTech } from "./matcher.js";
import { GENERIC_KEYWORDS, autoAliases, baseName } from "./aliases.js";
import { isVendorName, isVendorOnly } from "./names.js";
import { hardwareOf, gpuRows, gpuVersion } from "./hardware.js";

// 비교에 쓰는 현재 버전 (NVIDIA 드라이버는 장치 관리자 표기 32.0.15.9636도 596.36으로)
const currentOf = (tech) => parseVersion(hardwareOf(tech)?.gpu ? gpuVersion(tech.currentVersion) : tech?.currentVersion);

// 버전 문자열 처리: "1.26.3", "v2.4.62"뿐 아니라 제품마다 다른 뒷자리도 숫자로 읽음 (뒷자리를 버리면 취약한 버전이 '조치됨'으로 보임)
//   14.1-73.64(NetScaler) · 11.1.4-h41(PAN-OS) · 1.1.1zk(OpenSSL) · 10.6p2(OpenSSH) · 8.0 U3m(VMware) · R81.20 Take 174(Check Point)
//   7.2.1-69057-14(DSM) · 22.8R2.6(Ivanti) · R36 P7(NGINX Plus) · 8u513(Java) · 2.90(AAHH.3)C0(Zyxel) · 8.2.0-rc0(정식판보다 낮음)
const MAIN = /(?<![\w.])v?(r|x(?!64|86))?(\d+(?:\.\d+)*)/iy;
const PRE = /(?:[-_. ]?(?=rc|cr|beta|alpha|preview)|-(?=m\d))(rc|cr|m|beta|alpha|preview)[-.]?(\d+)(?![a-z\d])/iy;
const PRE_RANK = { rc: -1, cr: -1, m: -2, beta: -3, alpha: -4, preview: -4 };
const WORD = /(?:[-_+. ]?(?:jumbo hotfix take|hotfix|take|update|patch|build|esm|ubuntu|bn|sp|su|pl|cu)[-_ ]?|[-_ ]?[up]|[-_]?[hrb])(\d+(?:\.\d+)*)/iy;
const NUM = /[-_](\d+(?:\.\d+)*)(?![\d]*[a-z]{3})/iy;
const PAREN = /\([a-z]+\.(\d+)\)(?:c\d+)?/iy;
const LETTERS = /(?!x|ce|ee|gb|mb)([a-z]{1,2})(?![a-z\d])/iy;
const MONTH = /-(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)(?![a-z])/iy; // Adobe 2.4.6-2026-jul
const HUGE = 1e6; // 이보다 큰 숫자는 빌드 고유 번호라 비교에 쓰지 않음 (예: ESXi-9.0.2.0200-25953133)

function normalizeVersionText(text) {
  return String(text ?? "")
    .replace(/CVE-\d{4}-\d+/gi, " ")
    .replace(/\(?\bKB\s?\d+\)?/gi, " ")
    .replace(/(?<!\d)20\d{2}-\d{1,2}-\d{1,2}(?!\d)|(?<![\d.])20\d{2}\.\d{1,2}\.\d{1,2}(?![\d.])/g, " ")
    .replace(/\besxi?(\d)(\d)u(\d+)([a-z]?)/gi, "$1.$2 U$3$4")
    .replace(/\besxi?-(?=\d)/gi, "")
    .replace(/\b1\.8\.0[_.](\d+)(?:-b\d+)?/g, "8u$1"); // Java 8: 1.8.0_431 = 8u431
}
// 위치 at에서 시작하는 버전 하나: { text, arr, end } 또는 null
function readVersion(src, at) {
  const take = (re, pos) => { re.lastIndex = pos; return re.exec(src); };
  const m = take(MAIN, at);
  if (!m) return null;
  let arr = m[2].split(".").map(Number);
  const mainLen = arr.length;
  let end = at + m[0].length;
  for (let i = 0; i < 6; i++) {
    let x;
    if ((x = take(PRE, end))) {
      arr.push(PRE_RANK[x[1].toLowerCase()], Number(x[2]));
      end += x[0].length;
      break;
    }
    if ((x = take(WORD, end)) || (x = take(NUM, end))) {
      const nums = x[1].split(".").map(Number);
      // '12.2.3-12.2.15'처럼 범위를 적은 것은 뒷자리가 아님
      if (i === 0 && /^[-_]\d/.test(x[0]) && nums.length > 1 && nums[0] === arr[0]) break;
      if (nums.some(n => n >= HUGE)) break;
      if (i === 0 && (nums[0] >= 10000 || /take/i.test(x[0]))) while (arr.length < (nums[0] >= 10000 ? 3 : 2)) arr.push(0);
      arr = arr.concat(nums);
      end += x[0].length;
      continue;
    }
    if ((x = take(MONTH, end))) { arr.push("janfebmaraprmayjunjulaugsepoctnovdec".indexOf(x[1].toLowerCase()) / 3 + 1); end += x[0].length; break; }
    if ((x = take(PAREN, end))) { arr.push(Number(x[1])); end += x[0].length; break; }
    if ((x = take(LETTERS, end))) {
      arr.push([...x[1].toLowerCase()].reduce((n, c) => n * 26 + c.charCodeAt(0) - 96, 0));
      end += x[0].length;
      continue;
    }
    break;
  }
  // 숫자로 읽지 못하고 남은 뒷부분 ('1.11WWb04'의 'WWb04', 'ESXi-9.1.2.0-25946735'의 빌드 번호): 앞이 같을 때만 비교에 씀
  const tail = (/^(?:[^\s가-힣,~～|]|~(?=[a-z]))*/.exec(src.slice(end)) || [""])[0];
  Object.defineProperty(arr, "tail", { value: /\d/.test(tail) ? tail.toLowerCase() : "" });
  return { text: src.slice(at, end).replace(/^v/i, "").trim(), arr, end, mainLen, plain: arr.length === mainLen && mainLen === 1 && !m[1] };
}
function readVersions(text) {
  const src = normalizeVersionText(text);
  const out = [];
  for (let i = 0; i < src.length; i++) {
    if (!/[\dvrx]/i.test(src[i])) continue;
    const r = readVersion(src, i);
    if (r) { out.push({ ...r, at: i, src }); i = r.end - 1; }
  }
  return out;
}

export function parseVersion(s) {
  const src = normalizeVersionText(s);
  const first = src.search(/\d/);
  if (first < 0) return null;
  const all = readVersions(s);
  if (all.length) return all[0].arr;
  const m = src.match(/\d+(?:\.\d+)*/);
  return m[0].split(".").map(Number);
}

export function compareVersions(a, b) {
  const x = Array.isArray(a) ? a : parseVersion(a) || [];
  const y = Array.isArray(b) ? b : parseVersion(b) || [];
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return compareTails(x.tail, y.tail) || 0;
}
// 뒷부분끼리 비교: 숫자만 다르고 모양이 같으면 크기, 비교할 수 없으면 null
const BUILD_ONLY = /^-\d{7,}$/;
function compareTails(a = "", b = "") {
  if (a === b || !b) return 0; // 공지에 뒷부분이 없으면 앞 번호만으로 판단
  if (!a) return BUILD_ONLY.test(b) ? 0 : null; // 'ESXi 8.0 U3m'처럼 빌드 번호를 빼고 적은 것은 같은 버전으로 봄
  const shape = (s) => s.replace(/\d+/g, "#");
  if (shape(a) !== shape(b)) return null;
  const p = a.match(/\d+/g).map(Number), q = b.match(/\d+/g).map(Number);
  for (let i = 0; i < p.length; i++) if (p[i] !== q[i]) return p[i] < q[i] ? -1 : 1;
  return 0;
}
const mainEqual = (a, b) => { for (let i = 0; i < Math.max(a.length, b.length); i++) if ((a[i] || 0) !== (b[i] || 0)) return false; return true; };

// 표의 이 행을 확실히 읽을 수 없는지. 그런 행이 있으면 '해당 없음'이라고 하지 않고 '확인 필요'로 둠
//  - 숫자 앞에 출시 이름이 붙은 표기 ('Zurich Patch 12', 'SMR Jun-2026 Release 1'): 이름이 다르면 숫자를 비교할 수 없음
//  - 다른 제품의 버전으로 적은 해결 버전 (VMware Cloud Foundation 9.1.x.x → ESXi-9.1.0.0-25370933)
//  - 앞 번호는 같은데 뒷부분을 비교할 수 없는 버전
function unreadable(cur, row) {
  const aff = normalizeVersionText(row.affected).trim();
  if (/^(?!ver)[a-z]{3,}/i.test(aff) && /\d/.test(aff) && !/\d\.\d/.test(aff)) return true;
  if (/\besxi/i.test(String(row.fixed)) && !/\besx/i.test(String(row.product || "esx"))) return true;
  return [...readVersions(row.affected), ...readVersions(row.fixed)]
    .some(x => mainEqual(cur, x.arr) && compareTails(cur.tail, x.arr.tail) === null);
}

// "1.26.3, 1.27.4 이상" 같은 해결 버전 칸에서 버전 후보만 뽑기 (날짜·CVE·KB 번호, 숫자 하나뿐인 것은 제외)
export function versionsIn(text) {
  return [...new Set(readVersions(text).filter(r => !r.plain).map(r => r.text))];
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
  return keywords(tech).some(k => !GENERIC_KEYWORDS.has(k) && hit(k, product, true));
}
// 여러 제품을 만드는 이름만 적었을 때 뜻하는 대표 제품
// ('Apache 2.4.58'에 Tomcat 버전을, 'Spring 6.1'에 Spring Security 버전을 권하지 않음)
function mainProduct(tech) {
  const name = baseName(tech?.name);
  const cur = parseVersion(tech?.currentVersion);
  if (/^(?:spring|스프링)$/.test(name)) return "spring framework";
  // 'Linux 6.6.103'처럼 커널 버전을 적은 경우만 (배포판 버전 '8.9', '7.9.2009'는 커널과 비교하면 안 됨)
  if (/^(?:linux|리눅스|kernel|커널)$/.test(name) && cur?.length >= 3 && cur[0] <= 7 && cur[2] < 1000) return "linux kernel";
  if (!/^(?:apache|아파치)(?:\s*(?:web server|웹\s?서버))?$/.test(name.replace(/\s+2(?:\.\d+)*$/, ""))) return "";
  return (cur?.[0] ?? 2) <= 2 ? "apache http server" : "apache tomcat";
}
// 이름은 들어 있지만 다른 제품인 행의 제품명 (예: Nginx → nginx-ui)
export function siblingProducts(tech, rows = [], title = "") {
  if (isVendorOnly(tech?.name) || hardwareOf(tech)?.gpu) return [];
  const list = lookups(tech, title, productText(rows)).filter(x => !x.cellOnly).map(x => x.tech);
  const names = [...new Set(list.flatMap(t => keywords(t)))].filter(k => !GENERIC_KEYWORDS.has(k))
    .map(k => new RegExp(`(^|[^a-z0-9])${reEsc(k)}(?=$|[^a-z0-9])`));
  const own = new Set(productRows(tech, rows, title));
  return [...new Set(rows.filter(v => !own.has(v) && !list.some(t => specificHit(t, String(v.product || "").trim().toLowerCase())) &&
    names.some(re => re.test(String(v.product || "").toLowerCase()))).map(v => String(v.product).trim()))];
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
const ENVIRONMENT = /^(?:windows|linux|ubuntu|debian|centos|rhel|red hat|android|ios|ipados|macos|docker|kubernetes|vmware|esxi|vsphere|synology|dsm)(?:$|\s+(?:vsphere|esxi?|server|kernel|dsm|\d)[^()]*$)/;
const MS_PRODUCT = /^(?:microsoft|ms|windows|iis|\.net)(?![a-z])/;
const productText = (rows) => rows.map(r => String(r.product || "").toLowerCase()).join("\n");
// title: 공지 제목. 등록한 이름의 행이 없으면 회사명을 뗀 이름, 다른 표기 순으로 찾음
export function productRows(tech, rows, title = "") {
  if (!rows.length) return [];
  if (hardwareOf(tech)?.gpu) return gpuRows(tech, rows);
  const own = effectiveTech(tech);
  if (isVendorOnly(own?.name)) {
    // 회사 이름만으로는 어느 제품인지 알 수 없음 → 사용자가 키워드에 제품 이름을 적었을 때만 그 제품으로
    const auto = new Set(autoAliases(own.name));
    const mine = (own.aliases || []).map(x => String(x).trim().toLowerCase()).filter(x => x && !auto.has(x) && !isVendorName(x) && !GENERIC_KEYWORDS.has(x));
    return mine.length ? productRows({ ...own, name: mine[0], aliases: mine.slice(1) }, rows, title) : [];
  }
  const direct = rowsByName(own, rows);
  if (direct.length || mainProduct(own)) return direct;
  for (const x of lookups(own, title, productText(rows))) {
    let found;
    if (x.cellOnly) {
      found = rows.filter(r => startsCell(x.tech.name, r.product));
      const exact = found.filter(r => String(r.product).trim().toLowerCase().startsWith(x.tech.name));
      if (exact.length) found = exact;
    } else found = rowsByName(x.tech, rows);
    if (found.length) return found;
  }
  return [];
}
function rowsByName(tech, rows) {
  const main = mainProduct(tech);
  if (main) return rows.filter(v => hit(main, String(v.product || "").trim().toLowerCase(), true));
  const core = coreName(tech);
  const coreRe = core ? new RegExp(`(^|[^a-z0-9])${reEsc(core)}(?=$|[^a-z0-9])`) : null;
  const hits = rows.filter(v => {
    const prod = String(v.product || "").trim().toLowerCase();
    if (!prod || !techMatches(prod, tech) || !specificHit(tech, prod)) return false;
    // 괄호 안에서만 걸렸으면 괄호 안에 기술의 정확한 이름(에디션 제외)이 있을 때만 사용
    // 단, 괄호 안이 지원 환경(OS·컨테이너 등)이면 Microsoft 제품 표에서만 사용 (예: 'Quick Support (Android)', 'APT (Ubuntu)'는 다른 제품)
    return !onlyInQualifier(tech, prod) || (coreRe && coreRe.test(prod) && (!ENVIRONMENT.test(core) || MS_PRODUCT.test(prod)));
  });
  // 제품명으로 적힌 행이 있으면 괄호 안에만 나오는 행은 뺌 (OpenSSH에 'Alpine Linux 3.19 (openssh)' 패키지 버전을 권하지 않음)
  const inHead = hits.filter(v => !onlyInQualifier(tech, String(v.product || "").trim().toLowerCase()));
  if (inHead.length && inHead.length < hits.length) hits.splice(0, hits.length, ...inHead);
  // MS 표의 Hotpatch 행은 Hotpatch를 쓰는 서버용 빌드: 일반 행이 있으면 기술 이름에 hotpatch가 없을 때 뺌
  const wantsHotpatch = keywords(tech).some(k => /hotpatch/.test(k)) || /hotpatch/i.test(String(tech?.name || ""));
  if (!wantsHotpatch) {
    const isHot = (v) => /hotpatch/i.test(String(v.product || "")) && !/hotpatch\s*포함/i.test(String(v.product || ""));
    if (hits.some(v => !isHot(v))) for (let i = hits.length - 1; i >= 0; i--) if (isHot(hits[i])) hits.splice(i, 1);
  }
  // 이름에 연도가 있으면 다른 연도 제품의 행은 쓰지 않음 (SQL Server 2019에 2022의 빌드를 권하지 않음)
  const years = (s) => String(s || "").match(/(?<!\d)(?:19|20)\d{2}(?!\d)/g) || [];
  const mine = years(tech?.name);
  if (mine.length) {
    for (let i = hits.length - 1; i >= 0; i--) {
      const y = years(hits[i].product);
      if (y.length && !y.some(x => mine.includes(x))) hits.splice(i, 1);
    }
  }
  const name = String(tech?.name || "").trim().toLowerCase();
  if (!name) return hits;
  const re = new RegExp(`(^|[^a-z0-9])${reEsc(name)}(?=$|[^a-z0-9])`);
  let exact = hits.filter(v => re.test(String(v.product).toLowerCase()));
  // '.NET Framework 4.8'로 등록했으면 '4.8.1' 행은 뺌 (4.8 행이 따로 있을 때)
  const strict = new RegExp(`(^|[^a-z0-9])${reEsc(name)}(?=$|[^a-z0-9.])`);
  if (exact.some(v => strict.test(String(v.product).toLowerCase()))) exact = exact.filter(v => strict.test(String(v.product).toLowerCase()));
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
  const cur = currentOf(tech);
  const candidates = [];
  const murky = new Set(); // 확실히 읽지 못한 행이 있는 공지: 나머지 행만으로 '조치됨'이라고 하지 않음
  for (const p of posts) {
    const rows = p.extracted_versions || [];
    const named = rows.filter(v => String(v.product || "").trim());
    const hits = productRows(tech, named, p.title);
    const use = hits.length ? hits : (named.length ? [] : rows);
    for (const v of use) {
      if (cur && unreadable(cur, v)) { murky.add(p.id); continue; }
      for (const ver of versionsIn(v.fixed)) candidates.push({ ver, post: p.id, cve: v.cve, product: v.product, affected: v.affected, fixed: v.fixed });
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
  const results = [...byPost.values()].map(list => targetForPost(cur, list)).filter((r, i) => r && !(r.patched && murky.has([...byPost.keys()][i])));
  const needed = results.filter(r => r.ver);
  if (needed.length) return out(pick(needed, true));
  return results.length ? { ver: "", post: "", patched: true } : null;
}

// 영향 버전 칸("25.0.0 이상 26.15.0 미만", "22.24.0 미만", "1.23.3" 등)에 현재 버전이 들어가는지
// true / false, 해석할 수 없으면 null
export function inAffectedRange(cur, affected) {
  const txt = String(affected ?? "").trim();
  if (!txt || !cur?.length) return null;
  if (/^(?:모든|전체)\s*버전$/.test(txt)) return true;
  // '9.0.x.x', '5.x': 그 계열 전체 (뒤에 이상·미만이 붙으면 아래에서 범위로 처리)
  const wild = txt.match(/^v?(\d+(?:\.\d+)*)(?:\.x)+$/i);
  if (wild) return wild[1].split(".").every((n, i) => Number(n) === (cur[i] ?? 0));
  const list = readVersions(txt.replace(/(\d)(?:\.x)+(?![a-z\d])/gi, "$1"));
  const word = (r) => (r.src.slice(r.end).match(/^(?:(?:[^\s가-힣,~～|]|~(?=[a-z]))*\d(?:[^\s가-힣,~～|]|~(?=[a-z]))*)?\s*(?:FIPS|\([^)]*\))?\s*(?:버전\s*)?(이상|초과|미만|이하|이전|이후)/i) || [])[1] || "";
  const bounds = list.map(r => ({ v: r.arr, w: word(r) })).filter(b => b.w);
  if (!bounds.length) {
    if (list.length === 2 && /^\s*[~～-]\s*$/.test(list[0].src.slice(list[0].end, list[1].at)) && list[0].at === 0) {
      if (!isCompatibleVersion(cur, list[0].arr)) return null;
      return compareVersions(cur, list[0].arr) >= 0 && compareVersions(cur, list[1].arr) <= 0;
    }
    if (list.length !== 1 || list[0].at !== 0 || list[0].src.slice(list[0].end).trim()) return null;
    // '8.0'처럼 앞자리만 적힌 행에 '8.0 U3k'를 쓰는 경우: 포함되는지 알 수 없으므로 해결 버전으로 판단
    const only = list[0].arr;
    if (cur.length > only.length && only.every((n, i) => n === cur[i]) && compareVersions(cur, only) !== 0) return null;
    return compareVersions(cur, only) === 0;
  }
  // '10.0.x 이하', '9.18 이하': 그 버전대에 속하는 자세한 버전(9.18.4)이 들어가는지는 'x'가 있을 때만 확실함
  const upTo = txt.match(/v?(\d+(?:\.\d+)*)((?:\.x)*)\s*(?:버전\s*)?이하/i);
  const head = upTo?.[1].split(".").map(Number);
  const inHead = !!head && (upTo[2] || head.length > 1) && startsWith(cur, head);
  for (const w of [["이상", "초과"], ["미만", "이하", "이전"]]) {
    const b = bounds.find(x => w.includes(x.w));
    if (!b) continue;
    if (!isCompatibleVersion(cur, b.v)) return null;
    const c = compareVersions(cur, b.v);
    if (b.w === "이상" && c < 0 || b.w === "초과" && c <= 0) return false;
    if (b.w === "이하" && c > 0 && inHead) return upTo[2] ? true : null;
    if (/미만|이전/.test(b.w) && c >= 0 || b.w === "이하" && c > 0) return false;
  }
  return true;
}

// 앞 두 자리가 같으면 같은 버전대 (8.3.20과 8.3.38). 두 자리뿐인 빌드 번호(26100.10251)는 버전대를 알 수 없어 뺌
const sameSeries = (a, b) => a?.length > 2 && b?.length > 2 && a[0] === b[0] && a[1] === b[1];
const startsWith = (cur, head) => cur?.length > head.length && head.every((n, i) => n === cur[i]);
// 제품명 끝에 적힌 버전대 ('PHP 8.3' → [8, 3])
const seriesOf = (product) => (String(product || "").match(/\s(\d+(?:\.\d+)+)$/) || [])[1]?.split(".").map(Number) || null;
// 제품명에 버전대를 적은 표에서 다른 버전대의 행인지 (지금 버전대의 행이 따로 있거나, 그 버전대의 '모든 버전'이라고 적힌 경우만)
function otherSeries(cur, rows, i) {
  const s = seriesOf(rows[i].product);
  if (!s || !cur?.length || startsWith(cur, s)) return false;
  // 제품명의 숫자가 버전 번호와 다른 체계면 비교하지 않음 (.NET Framework 4.8.1의 해결 버전은 4.8.9366.0)
  const own = readVersions(`${rows[i].affected} ${rows[i].fixed}`).filter(x => !x.plain);
  if (own.some(x => !startsWith(x.arr, s))) return false;
  return /^(?:모든|전체)\s*버전$/.test(String(rows[i].affected || "").trim()) ||
    rows.some(v => { const x = seriesOf(v.product); return x && startsWith(cur, x); });
}
// 버전대만 적고 해결 버전이 없는 행 ('9.23' 또는 '9.18 이하' → '해결 버전으로 마이그레이션'): 그 버전대를 쓰면 취약
function eolSeries(cur, row) {
  const m = String(row.affected || "").trim().match(/^v?(\d+(?:\.\d+)+)(?:\s*이하)?$/);
  return !!m && startsWith(cur, m[1].split(".").map(Number)) && /마이그레이션/.test(String(row.fixed || "")) && !versionsIn(row.fixed).length;
}

// 여러 행의 영향 범위 판정. 공지 표가 계열(메이저)별로 'X 미만'만 적어 둔 경우
// (예: Node.js 22.23.4 미만 / 24.22.1 미만 / 26.12.1 미만) 다른 계열의 'X 미만' 행은 현재 버전에 적용하지 않음
// → 22.24.0 사용 중일 때 '24.22.1 미만'을 근거로 취약하다고 하거나 24.x로 올리라고 하지 않음
const UPPER_ONLY = /(미만|이하|이전)/;
// 'X 미만' 칸에서 X ('R580 596.86 이전'처럼 앞에 다른 숫자가 있어도 미만·이하 바로 앞의 버전)
function upperOf(txt) {
  const list = readVersions(txt);
  return list.find(r => /^(?:(?:[^\s가-힣,~～|]|~(?=[a-z]))*\d(?:[^\s가-힣,~～|]|~(?=[a-z]))*)?\s*(?:FIPS|\([^)]*\))?\s*(?:버전\s*)?(?:미만|이하|이전)/i.test(r.src.slice(r.end))) || list[0] || null;
}
// rows: 공지 표의 행 { cve, product, affected, fixed }. '5.x'처럼 범위 없이 적힌 행은 해결 버전 이상을 쓰면 해당 없음
export function rangesFor(cur, rows) {
  const affectedList = rows.map(v => v.affected);
  const fixedList = rows.map(v => v.fixed);
  const rs = affectedList.map((a, i) => {
    if (eolSeries(cur, rows[i])) return true;
    if (otherSeries(cur, rows, i)) return false;
    const r = inAffectedRange(cur, a);
    // 그 버전 하나만 콕 집어 적은 행이면 해결 버전과 관계없이 취약 (해결 버전이 더 낮거나 '4.0 Secure Patch 1.0'처럼 앞자리가 같을 수 있음)
    const only = readVersions(a);
    if (r === true && only.length === 1 && !/\.x|모든|전체/i.test(String(a)) && compareVersions(cur, only[0].arr) === 0 && !/이상|초과|미만|이하|이전/.test(String(a))) return true;
    if (r !== true || (/이상|초과|미만|이하|이전/.test(String(a)) && !/^v?\d+(?:\.\d+)*(?:\.x)+\s*이하$/i.test(String(a).trim())) || /이후/.test(String(fixedList[i] || ""))) return r;
    const fx = readVersions(fixedList[i]).filter(x => !x.plain && isCompatibleVersion(cur, x.arr) && x.arr[0] === cur[0]);
    return fx.length && fx.every(x => compareVersions(cur, x.arr) >= 0) ? false : r;
  });
  // 핫픽스마다 'X 미만'을 적은 표(PAN-OS 12.1.4-h12 미만 / 12.1.7-h8 미만): 지금 버전의 핫픽스를 이미 적용했으면 다른 버전의 행은 해당 없음
  const uppers = affectedList.map(a => (UPPER_ONLY.test(a) && !/(이상|초과|[~～])/.test(a) ? upperOf(a) : null));
  const sameMain = (u) => u.arr.length > u.mainLen && u.arr.slice(0, u.mainLen).every((n, k) => n === cur[k]);
  if (cur?.length && uppers.some((u, i) => u && rs[i] === false && sameMain(u)) && !uppers.some((u, i) => u && rs[i] === true && sameMain(u))) {
    uppers.forEach((u, i) => { if (u && rs[i] === true) rs[i] = false; });
  }
  // 같은 취약점을 버전대마다 따로 고친 표(PHP 8.3.38 미만 / 8.4.29 미만): 지금 버전대의 해결 버전 이상을 쓰면 다른 버전대의 'X 미만' 행은 해당 없음
  // 취약점(CVE)이 다르면 그 버전대에는 해결 버전이 없다는 뜻일 수 있으므로 그대로 둠
  const ownFix = rows.map(v => readVersions(v.fixed).filter(x => !x.plain && sameSeries(cur, x.arr)));
  rows.forEach((v, i) => {
    if (rs[i] !== true || !uppers[i] || ownFix[i].length || !v.cve) return;
    const mine = rows.map((_, k) => k).filter(k => rows[k].cve === v.cve && ownFix[k].length);
    if (mine.length && mine.every(k => rs[k] !== true && ownFix[k].every(x => compareVersions(cur, x.arr) >= 0))) rs[i] = false;
  });
  const majors = new Set(affectedList.flatMap(a => readVersions(a).filter(r => !r.plain).map(r => r.arr[0])));
  if (majors.size < 2 || !cur?.length) return rs;
  return rs.map((r, i) => {
    const a = String(affectedList[i] || "");
    const upperOnly = r === true && UPPER_ONLY.test(a) && !/(이상|초과|[~～])/.test(a);
    return upperOnly && upperOf(a)?.arr[0] !== cur[0] ? false : r;
  });
}

// 공지 1건의 해결 버전 후보 중 현재 버전에 맞는 것
function targetForPost(cur, candidates) {
  const pick = (list) => list.sort((a, b) => compareVersions(a.ver, b.ver))[0];
  let comparable = candidates.filter(c => isCompatibleVersion(cur, parseVersion(c.ver)));
  if (!comparable.length) return null;
  // 영향 버전 범위가 적혀 있으면 현재 버전이 들어가는 행만 사용
  // (Node.js 22.x 사용 중인데 '26.0.0 이상 26.15.1 미만'만 있는 공지 → 26.15.1을 권하지 않음)
  const rs = rangesFor(cur, comparable);
  const ranged = comparable.map((c, i) => ({ c, r: rs[i] }));
  if (ranged.some(x => x.r === true)) comparable = ranged.filter(x => x.r === true).map(x => x.c);
  else if (ranged.every(x => x.r === false)) return { ver: "", post: "", patched: true };
  else comparable = ranged.filter(x => x.r !== false).map(x => x.c);
  // 현재 버전과 가장 가까운 계열의 해결 버전만 사용
  // (PostgreSQL 16.x 사용 중이면 17.x 권고 안 함, nginx 1.26.x 사용 중이면 1.27.x 권고 안 함)
  const shared = (v) => { const x = parseVersion(v); let n = 0; while (n < x.length && n < cur.length && x[n] === cur[n]) n++; return n; };
  const best = Math.max(...comparable.map(c => shared(c.ver)));
  // 연도별로 나뉜 제품(SQL Server 2019/2022)인데 같은 계열 행이 없으면 다른 연도 제품의 버전이므로 권하지 않음
  if (best === 0 && comparable.every(c => /(?<!\d)20\d{2}(?!\d)/.test(c.product || ""))) return null;
  const pool = best > 0 ? comparable.filter(c => shared(c.ver) === best) : comparable;
  const higher = pool.filter(c => compareVersions(c.ver, cur) > 0);
  // 해결 버전이 있지만 모두 현재 버전 이하 → 이미 조치된 상태
  // (영향 범위에 들어가는데 더 높은 해결 버전을 찾지 못했으면 조치된 것이 아님)
  if (!higher.length) return rs.includes(true) ? null : { ver: "", post: "", patched: true };
  // 취약점마다 해결 버전이 다르면(10.1.58 / 10.1.59) 올린 뒤에도 남는 행이 없는 가장 낮은 버전
  pick(higher);
  // (같은 제품의 행끼리만: IIS처럼 OS마다 빌드가 다른 표는 서로 다른 제품)
  return higher.find(c => {
    const same = pool.filter(x => x.product === c.product);
    return !rangesFor(parseVersion(c.ver), same).includes(true);
  }) || higher[0];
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
    for (const v of productRows(tech, p.extracted_versions || [], p.title)) {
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
  const cur = currentOf(tech);
  if (!cur) return { verdict: "unknown", reason: "현재 버전이 입력되지 않았습니다.", fixed: "" };
  const rows = post?.extracted_versions || [];
  const named = rows.filter(v => String(v.product || "").trim());
  const hits = productRows(tech, named, post?.title);
  const use = hits.length ? hits : (named.length ? [] : rows);
  if (!use.length && isVendorOnly(tech?.name)) {
    return { verdict: "unknown", reason: "회사 이름만 등록되어 어느 제품인지 알 수 없습니다. 원문을 확인하고, 제품 이름으로 등록해 주세요.", fixed: "" };
  }
  const others = use.length ? [] : siblingProducts(tech, named, post?.title);
  if (others.length) {
    const list = others.slice(0, 3).join(", ") + (others.length > 3 ? " 등" : "");
    return { verdict: "unknown", reason: `다른 제품(${list})에 대한 공지입니다. 함께 쓰고 있는지 확인해 주세요.`, fixed: "" };
  }
  if (!use.length) return { verdict: "unknown", reason: "공지에 이 제품의 영향 버전 정보가 없습니다. 원문을 확인해 주세요.", fixed: "" };
  const label = (v) => `${v.product ? v.product + " " : ""}${v.affected || ""}`.trim();
  const rs = rangesFor(cur, use);
  const blurred = use.map(v => unreadable(cur, v));
  const inRange = use.find((v, i) => rs[i] === true && !blurred[i]);
  if (inRange) {
    return { verdict: "vulnerable", reason: `${curTxt}은(는) 영향 범위(${label(inRange)})에 포함됩니다.`, fixed: String(inRange.fixed || "") };
  }
  const t = autoTargetVersion(tech, [{ ...post, extracted_versions: use }]);
  if (t?.ver) return { verdict: "vulnerable", reason: `해결 버전 ${t.ver}보다 낮은 ${curTxt}을(를) 사용 중입니다.`, fixed: t.ver };
  if (blurred.includes(true)) return { verdict: "unknown", reason: "공지의 버전 표기를 등록한 버전과 확실히 비교할 수 없습니다. 원문을 확인해 주세요.", fixed: "" };
  if (t?.patched) return { verdict: "safe", reason: `${curTxt}은(는) 영향 범위 밖이거나 이미 해결 버전 이상입니다.`, fixed: "" };
  if (rs.every(r => r === false)) {
    return { verdict: "safe", reason: `${curTxt}은(는) 공지의 영향 범위에 포함되지 않습니다.`, fixed: "" };
  }
  return { verdict: "unknown", reason: "공지의 버전 표기와 현재 버전을 비교할 수 없습니다. 원문을 확인해 주세요.", fixed: "" };
}
