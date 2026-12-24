import { getSystems } from "./systems.js";
import { autoAliases, baseName, GENERIC_KEYWORDS } from "./aliases.js";
import { hardwareOf, gpuPost } from "./hardware.js";
import { VENDORS, isVendorName, vendorGroup, isCommonProduct, nameVariants, spellingsIn } from "./names.js";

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

// 이름 자체가 흔한 영어 단어라 본문에서는 일치로 보지 않는 기술 (예: 'SQL Server Express'의 express)
const AMBIGUOUS_NAMES = new Set(["express", "node", "edge", "office", "chrome"]);

// 'Node.js Driver', 'Python SDK'처럼 기술명 뒤에 붙어 다른 제품(부품)을 가리키는 말
const COMPONENT_SUFFIX = /^[\s\-]*(?:drivers?|sdks?|plug-?ins?|modules?|packages?|library|libraries|clients?|connectors?|bindings?|extensions?|add-?ons?|agents?|드라이버|플러그인|라이브러리|모듈)(?![a-z0-9])/;

// 이름이 비슷한 다른 제품 (NGINX ≠ nginx-ui·NGINX Ingress Controller, Vite ≠ vite-plus, MongoDB ≠ Spring Data MongoDB …)
// 바로 뒤에 붙는 말: '-ui'처럼 하이픈으로 이어진 이름(같은 제품을 뜻하는 -server, -core 등은 제외)과 자주 나오는 제품 이름
const SIBLING_AFTER = new RegExp("^(?:" + [
  String.raw`-(?!(?:server(?!-)|server-dom|core|kernel|software|enterprise|community|open|oss|ce|ee|lts|fpm|cli|embed|web|webmvc|webflux)(?![a-z]))[a-z]`,
  String.raw`\s+(?:ui|gateway fabric|ingress|instance manager|ai gateway|runner|operator|exporter|bigdata|console|svm|b2b|events|native|management studio|compass|atlas|ops manager|desktop|compose|hub|이미지|images?|mcp server|ai toolkit|connect for|xe|xr)(?![a-z0-9])`,
  String.raw`\s+[a-z]+sdk(?![a-z0-9])`,
  String.raw`\s+cloud(?![a-z0-9]|\s+[a-z])`
].join("|") + ")");
// 바로 앞에 붙는 말: '@cap-js/sqlite', 'setup-trivy', 'Spring Data MongoDB', 'Plug-in for IIS', 'Red Hat build of Keycloak'
const SIBLING_BEFORE = /(?:@[\w.-]+\/|(?<!(?:^|[^a-z0-9])(?:apache|microsoft|ms|oracle|google|ibm|f5))(?<=[a-z0-9])-|(?:^|[^a-z0-9])(?:spring(?: data)?|kics)\s+|(?:^|[^a-z0-9])(?:for|build of)\s+(?:(?:the|apache|microsoft|ms|oracle)\s+)?)$/;
const UPDATE_FOR = /(?:updates?|patch(?:es)?|fix(?:es)?|hotfix(?:es)?|rollup|advisory)\s+for\s+(?:[a-z]+\s+)?$/;
// 제품명 칸에서만: 'Jenkins Checkmarx AST Scanner', 'WebLogic Server Proxy Plug-in'처럼 몇 단어 뒤에 부품을 뜻하는 말이 오는 이름
// (공지 제목·본문에는 쓰지 않음: 'WordPress ○○ 플러그인 취약점' 공지는 WordPress 공지로 계속 보여야 함)
const COMPONENT_LATER = /^\s+(?:[\w.&+]+\s+){1,4}(?:plug-?ins?|scanner|toolkit|add-?ons?|extensions?|connectors?|drivers?|sdk|app|플러그인|확장)(?![a-z0-9])/;

// 버전 표의 'Quick Support (Windows, macOS)', 'Virtual GPU Manager (…, Ubuntu)'처럼 괄호 안에 지원 OS로만 적힌 이름
const OS_NAME = /^(?:ubuntu|debian|centos|android|ios|ipados|macos)(?![a-z])/;
const CELL_BEFORE = /^\s*[a-z][^가-힣]*\([^()]*$/;
const CELL_AFTER = /^[^()]*\)\s*$/;

function isOtherProduct(before, after, row, k) {
  if (COMPONENT_SUFFIX.test(after)) return true;
  if (!row && OS_NAME.test(k) && CELL_BEFORE.test(before.slice(-200).split(/[\n|]/).pop()) &&
    CELL_AFTER.test(after.slice(0, 200).split(/[\n|]/)[0]) && before.includes("\n")) return true;
  const b = before.slice(-60).split(/[\n|]/).pop();
  const a = after.slice(0, 80).split(/[\n|]/)[0];
  if (SIBLING_AFTER.test(a) || (SIBLING_BEFORE.test(b) && !UPDATE_FOR.test(b))) return true;
  return row && COMPONENT_LATER.test(a);
}

// OS 플랫폼: 다른 회사 공지 본문의 '(Windows Server)', '(Linux)' 같은 지원 환경 표기만으로는 일치로 보지 않음
const PLATFORMS = [
  { tech: /^(windows( server)?|microsoft windows( server)?)$/, title: /(^|[^a-z])(ms|microsoft|windows)([^a-z]|$)|마이크로소프트|윈도우/ },
  { tech: /^linux( kernel)?$/, title: /(^|[^a-z])(linux|kernel|ubuntu|debian|red ?hat|rhel|suse|centos|rocky|almalinux|oracle linux)([^a-z]|$)|리눅스|커널/ }
];

// MS 정기 보안 업데이트 공지 본문의 표에는 Windows에 들어 있는 부품(SQLite 등)도 나오므로
// 이런 공지에서는 Microsoft 제품만 본문으로 일치시킴
const MS_BULLETIN_TITLE = /(^|[^a-z])(ms|microsoft)([^a-z]|$)|마이크로소프트/;
const MS_FAMILY = /windows|microsoft|(^|\s)ms(\s|$)|iis|\.net|asp\.net|office|exchange|sharepoint|sql server|azure|edge|outlook|teams|visual studio|hyper-v|powershell|윈도우|마이크로소프트/;

// 본문에서 비교하지 않을 부분: 참고사이트 목록과 URL (예: ibm.com/support/pages/node/…, nodejs.org/…)
export function cleanBody(body) {
  return String(body || "")
    .replace(/□\s*참고\s*사이트[\s\S]*$/, " ")
    .replace(/이슈\s*트래커\s*\(\s*jira\s*\)/gi, " ") // 제조사가 쓰는 도구 이름일 뿐 Jira 공지가 아님
    .replace(/\b(?:https?:\/\/|www\.)\S+/gi, " ")
    .replace(/\b[a-z0-9.-]+\.(?:com|org|net|io|gov|kr|jp|co)\/\S*/gi, " ");
}

// 키워드가 s 안에 '독립된 이름'으로 나오는지 (영문은 단어 경계, 부품이나 이름이 비슷한 다른 제품이면 제외)
// row: 버전 표의 제품명 칸을 볼 때 true
export function hit(k, s, row = false) {
  if (!s) return false;
  if (!ascii(k)) {
    for (let i = s.indexOf(k); i !== -1; i = s.indexOf(k, i + 1)) {
      if (!isOtherProduct(s.slice(0, i), s.slice(i + k.length), row, k)) return true;
    }
    return false;
  }
  const re = new RegExp(`(^|[^a-z0-9])${reEsc(k)}(?=$|[^a-z0-9])`, "g");
  for (let m; (m = re.exec(s));) {
    const end = m.index + m[0].length;
    if (!isOtherProduct(s.slice(0, m.index + m[1].length), s.slice(end), row, k)) return true;
    re.lastIndex = m.index + 1;
  }
  return false;
}

// 제품 목록에서 고를 때 키워드에 함께 저장된 회사 이름('FortiOS'의 fortinet)은 그 회사의 모든 공지와 일치하게 되므로 찾는 말로 쓰지 않음
// (이름만으로 어떤 제품인지 알 수 없는 '가상화 서버' 같은 한글 이름이나 'Host'처럼 흔한 이름일 때는 씀)
export function effectiveTech(tech) {
  const os = hardwareOf(tech)?.os;
  if (os) tech = { ...tech, name: os }; // 장비 모델명은 그 장비의 운영체제 이름으로 찾음 (FortiGate 100F → FortiOS)
  const name = String(tech?.name || "").trim();
  const low = name.toLowerCase();
  const list = tech?.aliases || [];
  if (!ascii(name) || !list.some(isVendorName) || isVendorName(low)) return tech;
  const vendor = list.find(isVendorName).trim().toLowerCase();
  return {
    ...tech,
    name: isCommonProduct(baseName(low)) || low.length < 3 ? `${vendor} ${low}` : name,
    aliases: list.filter(x => !isVendorName(x))
  };
}

// 이름 앞부분이 회사가 아니라 제품 이름인 것 (Windows Server 2025, Spring Security, Linux Kernel …)
const FAMILY = /^(?:windows|linux|spring|sql|docker|nginx|gitlab|splunk|node\.?js|android|java|react|php|git|visual|exchange|mariadb|amazon|aws|azure)$/;

// 회사명을 붙여 등록한 기술 ('Citrix NetScaler ADC', 'F5 BIG-IP'): KISA 표에는 회사명 없이 'NetScaler ADC'로 적히므로 회사명을 뗀 이름으로도 찾음
// 반환: null | { name, cellOnly: 제품명 칸이 이 이름으로 시작할 때만 인정 (예: Oracle 공지의 'Database Server') }
function withoutVendor(name, title) {
  const low = String(name || "").trim().toLowerCase().replace(/\s+/g, " ");
  if (isVendorName(low)) return null;
  const head = String(title || "").toLowerCase();
  const named = (list) => list.some(v => hit(v, head));
  let rest = "", known = false, inTitle = false;
  for (const group of VENDORS) {
    const v = group.filter(x => low.startsWith(x + " ")).sort((x, y) => y.length - x.length)[0];
    if (v) { rest = low.slice(v.length + 1); known = true; inTitle = named(group); break; }
  }
  if (!known) {
    // 목록에 없는 회사: 공지 제목이 같은 이름으로 시작할 때
    const words = low.split(" ");
    if (words.length < 2 || FAMILY.test(words[0])) return null;
    const n = words.length > 2 && named([words.slice(0, 2).join(" ")]) ? 2 : named([words[0]]) ? 1 : 0;
    if (!n) return null;
    rest = words.slice(n).join(" ");
    inTitle = true;
  }
  const base = baseName(rest);
  if (!/[a-z가-힣]/.test(base) || GENERIC_KEYWORDS.has(rest) || GENERIC_KEYWORDS.has(base)) return null;
  if (isCommonProduct(base) || (ascii(base) && base.length < 3)) return inTitle ? { name: rest, cellOnly: true } : null;
  // 짧은 한 단어 이름은 다른 회사 제품과 겹칠 수 있어 제목에 회사나 제품 이름이 있을 때만
  if (!inTitle && !/[\s\-.\d]/.test(base) && base.length < 5 && !hit(base, head)) return null;
  return { name: rest, cellOnly: false };
}

// 이 공지에서 찾아볼 이름들: 등록한 이름 → 회사명을 뗀 이름 → 같은 기술의 다른 표기
const lookupCache = new Map(); // 이름 + 공지 제목 → 찾아볼 이름들
export function lookups(tech, title, text) {
  const own = effectiveTech(tech);
  const key = `${own?.name}\n${String(title || "").toLowerCase()}`;
  let names = lookupCache.get(key);
  if (!names) {
    if (lookupCache.size > 50000) lookupCache.clear();
    lookupCache.set(key, names = lookupNames(own?.name, title));
  }
  const list = names.map((x, i) => ({ cellOnly: x.cellOnly, tech: i ? { currentVersion: own?.currentVersion, name: x.name, aliases: [] } : own }));
  const seen = new Set(names.map(x => x.name));
  for (const x of names) if (!x.cellOnly) for (const name of spellingsIn(x.name, text)) {
    if (seen.has(name)) continue;
    seen.add(name);
    list.push({ cellOnly: false, tech: { currentVersion: own?.currentVersion, name, aliases: [] } });
  }
  return list;
}
function lookupNames(ownName, title) {
  const seen = new Set();
  const list = [];
  const add = (name, cellOnly = false) => {
    if (seen.has(name + "|" + cellOnly)) return;
    seen.add(name + "|" + cellOnly);
    list.push({ name, cellOnly });
  };
  const own = String(ownName || "").trim().toLowerCase();
  for (const name of [own, ...nameVariants(own)]) {
    add(name);
    const v = withoutVendor(name, title);
    if (!v) continue;
    add(v.name, v.cellOnly);
    if (!v.cellOnly) for (const x of nameVariants(v.name)) add(x);
  }
  return list;
}
// 제품명 칸이 이 이름으로 시작하는지
export function startsCell(name, cell) {
  const c = String(cell || "").trim().toLowerCase();
  const n = baseName(name);
  return c.startsWith(n) && !/^[a-z0-9]/.test(c.slice(n.length)) && hit(n, c, true);
}

// 제목(첫 줄)과 본문으로 나눈 결과. 기술 수 × 공지 수만큼 다시 계산하지 않도록 기억해 둠
const parsed = new Map();
function parseText(text) {
  const key = String(text || "");
  let r = parsed.get(key);
  if (!r) {
    const low = key.toLowerCase();
    const nl = low.indexOf("\n");
    r = nl === -1 ? { title: low, body: "" } : { title: low.slice(0, nl), body: cleanBody(low.slice(nl + 1)) };
    if (parsed.size > 1500) parsed.clear();
    parsed.set(key, r);
  }
  return r;
}

export function techMatches(text, tech) {
  if (hardwareOf(tech)?.gpu) {
    const { title, body } = parseText(text);
    if (gpuPost(title, body, tech)) return true;
    const auto = new Set(autoAliases(tech.name));
    const extra = (tech.aliases || []).filter(a => !isVendorName(a) && !auto.has(String(a).trim().toLowerCase()));
    return extra.length > 0 && matchesByName(text, { ...tech, name: extra[0], aliases: extra.slice(1) });
  }
  if (matchesByName(text, effectiveTech(tech))) return true;
  const { title, body } = parseText(text);
  // 회사 이름만 등록: 같은 회사의 다른 표기('체크포인트' ↔ 'Check Point')가 제목에 있으면 그 회사 공지
  const group = vendorGroup(tech?.name);
  if (group) return group.some(v => hit(v, title));
  return lookups(tech, title, title + "\n" + body).slice(1).some(x => x.cellOnly
    ? body.split(/[\n|]/).some(cell => startsCell(x.tech.name, cell))
    : matchesByName(text, x.tech));
}

// text의 첫 줄은 제목, 나머지는 본문
// - 기술명과 구체적인 키워드는 제목·본문 모두 검색 (단, express처럼 흔한 영어 단어 이름은 제목만)
// - 한글 자동 키워드(도커, 파이썬…)는 제목에서만 (본문의 '컨테이너 이미지(도커 등)' 같은 일반 언급 제외)
// - 'windows', 'microsoft', 'node' 같은 일반 단어는 본문이 없는 짧은 글(제품명 등)에서만 일치 근거로 씀
//   (예: 'Microsoft 제품 보안 업데이트 권고' 제목만으로 Exchange 공지를 Windows Server와 일치시키지 않음)
function matchesByName(text, tech) {
  const { title, body: rawBody } = parseText(text);
  const hasBody = rawBody.trim().length > 0;
  let body = rawBody;
  const name = String(tech?.name || "").trim().toLowerCase();
  const base = baseName(name);
  const auto = new Set(autoAliases(name));
  const own = new Set((tech?.aliases || []).map(x => String(x || "").trim().toLowerCase())
    .filter(k => !auto.has(k) && !GENERIC_KEYWORDS.has(k)));

  if (body) {
    const platform = PLATFORMS.find(p => p.tech.test(base) || p.tech.test(name));
    if (platform && !platform.title.test(title)) body = "";
    else if (!platform && MS_BULLETIN_TITLE.test(title) && !MS_FAMILY.test(name)) body = "";
  }

  return keywords(tech).some(k => {
    if (k === name || own.has(k)) return hit(k, title) || (!AMBIGUOUS_NAMES.has(k) || own.has(k) ? hit(k, body) : false);
    if (GENERIC_KEYWORDS.has(k)) return !hasBody && hit(k, title);
    if (!ascii(k)) return hit(k, title);
    return hit(k, title) || hit(k, body);
  });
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
