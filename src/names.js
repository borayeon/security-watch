import { baseName, GENERIC_KEYWORDS } from "./aliases.js";

// 같은 기술을 사람마다 다르게 적는 이름 처리 (회사명, 한글 이름, 줄임말, 띄어쓰기, 이름에 붙인 버전)
// 원래 이름으로 찾은 결과는 그대로 두고, 여기서 만든 이름으로 추가로 찾음

// 회사 이름. 같은 회사의 다른 표기를 한 줄에 묶음
export const VENDORS = [
  ["microsoft", "ms", "마이크로소프트"], ["palo alto networks", "palo alto", "팔로알토"], ["citrix", "시트릭스"], ["f5"],
  ["cisco", "시스코"], ["fortinet", "포티넷"], ["oracle", "오라클"], ["adobe", "어도비"], ["atlassian", "아틀라시안"], ["ibm"],
  ["vmware", "broadcom", "브이엠웨어"], ["google", "구글"], ["apple", "애플"], ["samsung", "삼성전자", "삼성"], ["hpe", "hp"],
  ["juniper networks", "juniper", "주니퍼"], ["check point", "checkpoint", "체크포인트"], ["trend micro", "트렌드마이크로"], ["red hat", "redhat", "레드햇"],
  ["apache", "아파치"], ["ivanti", "이반티"], ["sonicwall", "소닉월"], ["solarwinds", "솔라윈즈"], ["synology", "시놀로지"], ["veeam"],
  ["nvidia", "엔비디아"], ["sap"], ["jetbrains"], ["jfrog"], ["fortra"], ["tenable"], ["zyxel", "자이젤"], ["tp-link", "티피링크"], ["d-link", "디링크"],
  ["ubiquiti"], ["beyondtrust"], ["connectwise"], ["teamviewer", "팀뷰어"], ["zoom", "줌"], ["progress"], ["hashicorp"], ["elastic"],
  ["vercel"], ["anthropic"], ["mozilla", "모질라"], ["dell"], ["lenovo"], ["aqua security", "aquasecurity"]
];
const VENDOR_NAMES = new Set(VENDORS.flat());
// 회사 이름만 적힌 경우 그 회사의 모든 표기 (아니면 null)
export const vendorGroup = (s) => VENDORS.find(g => g.includes(String(s || "").trim().toLowerCase())) || null;
export const isVendorName = (s) => VENDOR_NAMES.has(String(s || "").trim().toLowerCase());

// 제품마다 버전 체계가 다른 회사. 회사 이름만 등록하면 어느 제품인지 알 수 없어 버전을 비교하지 않음
const MULTI_PRODUCT = new Set(["microsoft", "ms", "마이크로소프트", "cisco", "시스코", "fortinet", "포티넷", "oracle", "오라클", "adobe", "어도비",
  "atlassian", "아틀라시안", "ibm", "vmware", "broadcom", "브이엠웨어", "google", "구글", "apple", "애플", "sap", "ivanti", "이반티",
  "solarwinds", "솔라윈즈", "jetbrains", "red hat", "redhat", "레드햇", "hp", "hpe", "f5", "synology", "시놀로지", "nvidia", "엔비디아", "check point", "checkpoint", "체크포인트",
  "sonicwall", "소닉월", "trend micro", "트렌드마이크로", "juniper", "juniper networks", "주니퍼", "zyxel", "자이젤", "tp-link", "d-link", "ubiquiti"]);
export const isVendorOnly = (name) => MULTI_PRODUCT.has(baseName(name));

// 여러 회사 제품에 쓰이는 흔한 이름: 이것만으로는 어느 회사 제품인지 알 수 없음
const COMMON_PRODUCT = /^(?:ios|servers?|server suite|database(?: server)?|commerce|connect|security(?: gateway)?|boot|engine|kernel|gateway|hosts?|agent|client|desktop|console|manager|management(?: server| center)?|cloud|teams|word|excel|access|express|tools|core|framework|http server|web server|application server|mail server|enterprise server|studio|platform|enterprise|networks?|open source|plus|browser|ui|bridge|spark|payments|fusion|workstation|director|flow|drive|mail|photos|calendar|open|data|exchange|web|check|red|trend|palo|secure|virtual|workplace|remote control|remote support|cloud foundation|media server|portable|full client|quick support)$/;
export const isCommonProduct = (s) => COMMON_PRODUCT.test(s);

const KOREAN = [
  ...VENDORS.flatMap(g => g.filter(x => /[가-힣]/.test(x)).map(x => [x, g[0]])).sort((a, b) => b[0].length - a[0].length),
  ["윈도우즈", "windows"], ["윈도우", "windows"], ["윈도", "windows"], ["톰캣", "tomcat"], ["톰켓", "tomcat"], 
  ["엔진엑스", "nginx"], ["엔진x", "nginx"], ["레디스", "redis"], ["포스트그레스큐엘", "postgresql"], ["포스트그레스", "postgresql"], ["포스트그레", "postgresql"],
  ["마이에스큐엘", "mysql"], ["마리아디비", "mariadb"], ["마리아db", "mariadb"], ["몽고디비", "mongodb"], ["몽고db", "mongodb"], ["젠킨스", "jenkins"],
  ["깃허브", "github"], ["깃랩", "gitlab"], ["워드프레스", "wordpress"], ["스프링부트", "spring boot"], ["스프링", "spring"], ["부트", "boot"], ["프레임워크", "framework"],
  ["리눅스", "linux"], ["커널", "kernel"], ["우분투", "ubuntu"], ["데비안", "debian"], ["쿠버네티스", "kubernetes"], ["도커", "docker"],
  ["노드", "node"], ["파이썬", "python"], ["자바", "java"], ["크롬", "chrome"], ["안드로이드", "android"], ["엘라스틱서치", "elasticsearch"], ["카프카", "kafka"],
  ["장고", "django"], ["라라벨", "laravel"], ["리액트", "react"], ["지라", "jira"], ["컨플루언스", "confluence"], ["웹로직", "weblogic"], ["웹스피어", "websphere"],
  ["넷스케일러", "netscaler"], ["포티게이트", "fortigate"], ["키클락", "keycloak"], ["스플렁크", "splunk"], ["그라파나", "grafana"], ["삼바", "samba"],
  ["아크로뱃", "acrobat"], ["익스체인지", "exchange"], ["오피스", "office"], ["엣지", "edge"], ["파이어폭스", "firefox"], ["닷넷", ".net"], ["오픈", "open"], ["제품", ""], ["웹서버", ""], ["웹 서버", ""], ["서버", "server"]
];
// 줄임말·흔히 부르는 이름 → KISA 공지에 적히는 이름
const FULL_NAME = {
  "apache": ["apache http server"], "httpd": ["apache http server"], "apache httpd": ["apache http server"], "apache web server": ["apache http server"],
  "jira data center": ["jira"], "jira server": ["jira"], "apache2": ["apache http server"], "k8s": ["kubernetes"], "kube": ["kubernetes"],
  "mssql": ["sql server"], "ms-sql": ["sql server"], "ms sql": ["sql server"], "mssql server": ["sql server"], "ms-sql server": ["sql server"], "ms sql server": ["sql server"],
  "pg": ["postgresql"], "pgsql": ["postgresql"], "postgre": ["postgresql"], "postgres": ["postgresql"], "mongo": ["mongodb"], "maria": ["mariadb"],
  "node": ["node.js"], "node js": ["node.js"], "reactjs": ["react"], "react.js": ["react"], "react js": ["react"], "next": ["next.js"],
  "jdk": ["java se", "openjdk"], "jre": ["java se", "openjdk"], "oracle jdk": ["java se"], "open jdk": ["openjdk"],
  "esxi": ["vmware esxi", "vmware esx"], "esx": ["vmware esx", "vmware esxi"], "vmware esxi": ["vmware esx"], "vsphere esxi": ["vmware esxi", "vmware esx"],
  "vcenter": ["vmware vcenter"], "vcsa": ["vmware vcenter"],
  "fortigate": ["fortios"], "ilo": ["integrated lights-out"], "wls": ["weblogic server"], "was": [], "ssh": ["openssh"], "sshd": ["openssh"],
  "rhel": ["red hat enterprise linux"], "veeam b&r": ["veeam backup & replication", "backup & replication"], "veeam backup and replication": ["veeam backup & replication", "backup & replication"],
  "cisco asa": ["secure firewall asa", "adaptive security appliance"], "asa": ["secure firewall asa", "adaptive security appliance"],
  "secure firewall adaptive security appliance software": ["adaptive security appliance", "secure firewall asa"],
  "secure firewall threat defense software": ["threat defense", "secure firewall ftd"],
  "cisco ftd": ["secure firewall ftd", "threat defense"], "ftd": ["secure firewall ftd", "threat defense"],
  "exchange": ["exchange server"], "ms exchange": ["exchange server"], "microsoft exchange": ["exchange server"],
  "office": ["microsoft office"], "ms office": ["microsoft office"], "office 365": ["microsoft office"], "microsoft 365": ["microsoft office"], "o365": ["microsoft office"], "m365": ["microsoft office"],
  "check point management server": ["security management server"], "palo alto": ["pan-os"], "palo alto networks": ["pan-os"], "synology nas": ["dsm"], "cisco identity services engine": ["cisco ise", "ise"], "identity services engine": ["cisco ise"],
  "dotnet framework": [".net framework"], "net framework": [".net framework"], "gitlab community edition": ["gitlab ce"], "gitlab enterprise edition": ["gitlab ee"],
  "win": ["windows"], "win server": ["windows server"], "winserver": ["windows server"], "wordpress core": ["wordpress"], "wp": ["wordpress"]
};
const FILLER = /\s+(?:server|community edition|community server|enterprise edition|community|data center|ce|ee|oss|lts|ltm|db|dbms|database|software|데이터베이스|디비|웹서버|웹 서버|엔진|소프트웨어|프로그램|방화벽|라이브러리)$/;
const usable = (s) => /[a-z가-힣]/.test(s) && !GENERIC_KEYWORDS.has(s) && !GENERIC_KEYWORDS.has(baseName(s)) && !COMMON_PRODUCT.test(baseName(s)) && !VENDOR_NAMES.has(baseName(s));

const cache = new Map();
// 등록한 이름과 같은 기술을 가리키는 다른 이름들 (원래 이름은 빼고, 가까운 것부터)
export function nameVariants(name) {
  const low = String(name || "").normalize("NFC").trim().toLowerCase().replace(/\s+/g, " ");
  if (cache.has(low)) return cache.get(low);
  const out = new Set();
  const add = (s) => { if (s && s !== low && usable(s)) out.add(s); };
  const step = (s) => {
    add(s);
    const m = s.match(/^(.*?[^\d\s].*?)\s+v?(\d[\w.]*)$/);
    const base = m ? m[1] : baseName(s);
    const version = m ? m[2] : s.slice(base.length).trim();
    for (const full of FULL_NAME[s] || FULL_NAME[base] || []) add(FULL_NAME[s] || !version ? full : `${full} ${version}`.trim());
    const short = base.replace(FILLER, "").trim();
    const words = short.split(" ");
    // 'Redis 서버' → 'redis', 'VMware vCenter Server' → 'vmware vcenter' ('Log Server'의 log처럼 흔한 말만 남으면 안 됨)
    if (short !== base && baseName(short) === short && short.length >= 5 && (words.length === 1 || VENDOR_NAMES.has(words.slice(0, -1).join(" "))) && short !== "apache http") {
      add(`${short} ${version}`.trim());
      for (const full of FULL_NAME[short] || []) add(`${full} ${version}`.trim());
    }
  };
  let s = low;
  step(s);
  s = s.replace(/-(server|community|ce|ee)$/, " $1").replace(/^win(?:dows)?\s*(?=20(?:08|12|16|19|22|25)(?!\d))/, "windows server ");
  step(s);
  s = s.replace(/\s*\([^)]*\)/g, " ").replace(/\s*\[[^\]]*\]/g, " ").replace(/_/g, " ");
  for (const [ko, en] of KOREAN) if (s.includes(ko)) s = s.split(ko).join(` ${en} `);
  s = s.replace(/\s+/g, " ").trim();
  step(s);
  // 'Windows Server 2019/2022', 'nginx 1.26 ~ 1.28'처럼 여러 버전
  s = s.replace(/\s+v?\d[\d.x]*(?:\s*[/,~&]\s*v?\d[\d.x]*)+$/, "").trim();
  step(s);
  // 붙여 쓴 버전: 'Tomcat9', 'nginx-1.28.0', 'PHP8.2'
  const glued = s.match(/^(.*?[a-z가-힣])[\s\-]*v?(\d+(?:\.[\dx]+)*)$/);
  if (glued && glued[1].replace(/[^a-z가-힣]/g, "").length >= 3) step(`${glued[1]} ${glued[2]}`);
  s = s.replace(/\s+(?:v|ver|version|버전)\.?\s*(?=\d)/, " ");
  step(s);
  const list = [...out].slice(0, 12);
  if (cache.size > 2000) cache.clear();
  cache.set(low, list);
  return list;
}

// 띄어쓰기·하이픈만 다른 표기 찾기: 'BIG IP' ↔ 'BIG-IP', 'SpringBoot' ↔ 'Spring Boot'
const spellingRe = new Map();
export function spellingsIn(name, text) {
  const base = baseName(name);
  const version = String(name).slice(base.length).trim();
  if (!spellingRe.has(base)) {
    const letters = base.replace(/[\s\-._]/g, "");
    if (spellingRe.size > 2000) spellingRe.clear();
    spellingRe.set(base, /^[a-z0-9]{5,}$/.test(letters) || /^\d[a-z]{3,}$/.test(letters)
      ? new RegExp(`(?<![a-z0-9])${[...letters].join("[ \\-._]?")}(?![a-z0-9])`, "g") : null);
  }
  const re = spellingRe.get(base);
  if (!re) return [];
  return [...new Set(String(text || "").match(re) || [])].filter(x => x !== base).map(x => `${x} ${version}`.trim());
}
