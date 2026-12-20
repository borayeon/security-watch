import { getSystems } from "./systems.js";
import { autoAliases, baseName, GENERIC_KEYWORDS } from "./aliases.js";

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
    .replace(/\b(?:https?:\/\/|www\.)\S+/gi, " ")
    .replace(/\b[a-z0-9.-]+\.(?:com|org|net|io|gov|kr|jp|co)\/\S*/gi, " ");
}

// 키워드가 s 안에 '독립된 이름'으로 나오는지 (영문은 단어 경계, 뒤에 Driver/SDK 등이 붙으면 제외)
function hit(k, s) {
  if (!s) return false;
  if (!ascii(k)) {
    for (let i = s.indexOf(k); i !== -1; i = s.indexOf(k, i + 1)) {
      if (!COMPONENT_SUFFIX.test(s.slice(i + k.length))) return true;
    }
    return false;
  }
  const re = new RegExp(`(^|[^a-z0-9])${reEsc(k)}(?=$|[^a-z0-9])`, "g");
  for (let m; (m = re.exec(s));) {
    const end = m.index + m[0].length;
    if (!COMPONENT_SUFFIX.test(s.slice(end))) return true;
    re.lastIndex = m.index + 1;
  }
  return false;
}

// text의 첫 줄은 제목, 나머지는 본문
// - 기술명과 구체적인 키워드는 제목·본문 모두 검색 (단, express처럼 흔한 영어 단어 이름은 제목만)
// - 한글 자동 키워드(도커, 파이썬…)는 제목에서만 (본문의 '컨테이너 이미지(도커 등)' 같은 일반 언급 제외)
// - 'windows', 'microsoft', 'node' 같은 일반 단어는 본문이 없는 짧은 글(제품명 등)에서만 일치 근거로 씀
//   (예: 'Microsoft 제품 보안 업데이트 권고' 제목만으로 Exchange 공지를 Windows Server와 일치시키지 않음)
export function techMatches(text, tech) {
  const hay = String(text || "").toLowerCase();
  const nl = hay.indexOf("\n");
  const title = nl === -1 ? hay : hay.slice(0, nl);
  const rawBody = nl === -1 ? "" : cleanBody(hay.slice(nl + 1));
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
