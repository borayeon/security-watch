// 잘 알려진 기술의 기본 검색 키워드 (사용자가 따로 입력하지 않아도 자동 적용)
export const ALIAS_HINTS = {
  "node.js": ["nodejs", "node"],
  "postgresql": ["postgres"],
  "windows server": ["windows", "윈도우"],
  "windows iis": ["iis", "microsoft iis", "internet information services"],
  "iis": ["microsoft iis", "internet information services"],
  "express": ["express.js", "expressjs"],
  "microsoft": ["ms", "windows", "마이크로소프트"],
  "microsoft iis": ["iis", "microsoft"],
  "microsoft azure": ["azure", "애저"],
  "microsoft office": ["office", "오피스"],
  "microsoft edge": ["edge"],
  "linux kernel": ["linux", "리눅스"],
  "linux": ["리눅스"],
  "python": ["파이썬"],
  "docker": ["도커"],
  "nvidia": ["엔비디아"],
  "mongodb server": ["mongodb", "mongo"],
  "mongodb": ["mongo"],
  "google chrome": ["chrome", "크롬"],
  "vmware": ["esxi", "vcenter"],
  "apache": ["httpd", "tomcat"],
  "adobe": ["acrobat", "coldfusion"],
  "citrix": ["netscaler"],
  "fortinet": ["fortigate", "fortianalyzer", "fortimanager"],
  "palo alto networks": ["pan-os", "palo alto"],
  "atlassian": ["jira", "confluence"]
};

// 여러 제품에 두루 쓰이는 일반 단어: 공지 '제목'에 있을 때만 일치로 봄
// (예: TeamViewer 공지 본문의 '지원 OS: Windows'만으로 Windows Server와 일치시키지 않음)
export const GENERIC_KEYWORDS = new Set([
  "windows", "윈도우", "microsoft", "마이크로소프트", "ms", "linux", "리눅스", "sql", "server", "서버",
  "office", "오피스", "edge", "node", "google", "apple", "oracle", "ibm", "cisco", "apache"
]);

// 끝의 버전·연도·에디션 표기를 뗀 기본 이름
// (Windows Server 2025 → windows server, SQL Server 2019 → sql server, Windows 11 Pro → windows 11)
const EDITION_RE = /\s+(?:v?\d[\w.\-]*|r\d+|sp\d+|pro|home|enterprise|standard|datacenter|education|express|lts|ltsc)$/i;
export function baseName(name) {
  let s = String(name || "").trim().toLowerCase();
  for (let i = 0; i < 3; i++) {
    const next = s.replace(EDITION_RE, "").trim();
    if (GENERIC_KEYWORDS.has(next)) break; // 'windows 11' → 'windows'처럼 일반 단어만 남으면 중단
    if (next === s) break;
    s = next;
  }
  return s;
}

// 기술명만으로 만드는 자동 키워드: 알려진 별칭 + 점 없는 표기(node.js → nodejs) + 버전 뗀 이름
export function autoAliases(name) {
  const low = String(name || "").trim().toLowerCase();
  if (!low) return [];
  const base = baseName(low);
  const out = new Set([...(ALIAS_HINTS[low] || []), ...(base !== low ? ALIAS_HINTS[base] || [] : [])]);
  if (base !== low && base.length >= 3) out.add(base);
  const nodot = low.replace(/\./g, "");
  if (nodot.length >= 3 && nodot !== low) out.add(nodot);
  return [...out];
}
