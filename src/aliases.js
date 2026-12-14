// 잘 알려진 기술의 기본 검색 키워드 (사용자가 따로 입력하지 않아도 자동 적용)
export const ALIAS_HINTS = {
  "node.js": ["nodejs", "node"],
  "postgresql": ["postgres"],
  "windows server": ["windows", "microsoft", "윈도우"],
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

// 기술명만으로 만드는 자동 키워드: 알려진 별칭 + 점 없는 표기(node.js → nodejs)
export function autoAliases(name) {
  const low = String(name || "").trim().toLowerCase();
  if (!low) return [];
  const out = new Set(ALIAS_HINTS[low] || []);
  const nodot = low.replace(/\./g, "");
  if (nodot.length >= 3 && nodot !== low) out.add(nodot);
  return [...out];
}
