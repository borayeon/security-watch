// 기술별 '현재 버전' 확인 방법과 입력 형식 (KISA 공지의 해결 버전 표기와 같은 형식으로 입력해야 자동 비교됨)
// key: 소문자 기술명 또는 그 일부. cmd: 확인 방법, ex: 입력 예, note: 주의할 점
window.VERSION_GUIDES = [
  { keys: ["node.js", "nodejs", "node"], cmd: "node -v", ex: "22.13.0", note: "앞의 v는 빼고 세 자리 모두 입력" },
  { keys: ["express"], cmd: "npm ls express", ex: "5.1.0" },
  { keys: ["nodemailer"], cmd: "npm ls nodemailer", ex: "6.9.16" },
  { keys: ["sql.js", "sqlite"], cmd: "sqlite3 --version (또는 앱 정보)", ex: "3.46.1" },
  { keys: ["postgresql", "postgres"], cmd: "psql --version 또는 SELECT version();", ex: "16.4", note: "KISA도 메이저.마이너 두 자리(16.16)로 표기" },
  { keys: ["mysql"], cmd: "mysql --version", ex: "8.0.40" },
  { keys: ["mariadb"], cmd: "mariadb --version", ex: "10.11.10" },
  { keys: ["mongodb"], cmd: "mongod --version", ex: "7.0.14" },
  { keys: ["redis"], cmd: "redis-server --version", ex: "7.2.5" },
  { keys: ["nginx"], cmd: "nginx -v", ex: "1.26.0", note: "NGINX Plus는 R36 대신 37.0.8.1 같은 숫자 버전으로 입력" },
  { keys: ["apache tomcat", "tomcat"], cmd: "bin/version.sh (version.bat)", ex: "9.0.98" },
  { keys: ["apache http server", "httpd"], cmd: "httpd -v (apachectl -v)", ex: "2.4.62" },
  { keys: ["openssl"], cmd: "openssl version", ex: "3.0.15", note: "1.1.1w처럼 끝 글자가 있으면 숫자 부분만 비교됨" },
  { keys: ["php"], cmd: "php -v", ex: "8.3.14" },
  { keys: ["python", "파이썬"], cmd: "python --version", ex: "3.11.9", note: "3.11이 아니라 끝자리까지 입력" },
  { keys: ["java", "jdk", "jre", "openjdk"], cmd: "java -version", ex: "17.0.13", note: "Java 8은 1.8.0_431 대신 8u431 → KISA 표기(1.8.0)와 맞춰 1.8.0.431로 입력" },
  { keys: ["docker"], cmd: "docker version (Engine 버전)", ex: "27.3.1", note: "Docker Desktop을 쓰면 Desktop 버전(4.36.0)을 기술명 'Docker Desktop'으로 따로 등록" },
  { keys: ["kubernetes", "kubectl"], cmd: "kubectl version", ex: "1.31.2" },
  { keys: ["linux kernel", "linux", "커널"], cmd: "uname -r", ex: "6.8.0", note: "6.8.0-45-generic이면 앞의 6.8.0만" },
  { keys: ["windows server", "windows 10", "windows 11", "windows"], cmd: "winver 또는 PowerShell: [Environment]::OSVersion.Version", ex: "20348.2849",
    note: "KISA·MS 공지는 OS 빌드 번호로 표기. '2022' 같은 연도로는 자동 계산이 안 됨. 10.0.20348.2849에서 뒤의 20348.2849만 입력" },
  { keys: ["iis", "windows iis", "microsoft iis"], cmd: "winver (IIS는 OS 빌드를 따라감)", ex: "17763.6532", note: "IIS 버전(10.0)이 아니라 OS 빌드 번호로 입력" },
  { keys: [".net framework"], cmd: "레지스트리 Release 값 또는 파일 버전", ex: "4.8.9290.0" },
  { keys: ["sql server", "mssql"], cmd: "SELECT @@VERSION;", ex: "16.0.4165.4", note: "연도(2022)가 아니라 빌드 번호로 입력" },
  { keys: ["exchange"], cmd: "Get-ExchangeServer | fl AdminDisplayVersion", ex: "15.2.1544.14" },
  { keys: ["chrome", "크롬"], cmd: "chrome://version", ex: "131.0.6778.86" },
  { keys: ["fortios", "fortigate", "fortinet"], cmd: "get system status", ex: "7.4.5" },
  { keys: ["pan-os", "palo alto"], cmd: "show system info", ex: "10.2.12" },
  { keys: ["gitlab"], cmd: "관리자 > 도움말 또는 /help", ex: "17.5.2" },
  { keys: ["jenkins"], cmd: "화면 오른쪽 아래 버전", ex: "2.479.2" },
  { keys: ["spring"], cmd: "pom.xml / build.gradle의 의존성 버전", ex: "6.1.14" },
  { keys: ["log4j"], cmd: "의존성 버전", ex: "2.24.1" },
  { keys: ["vmware", "esxi", "vcenter"], cmd: "vSphere Client > 정보", ex: "8.0.3" }
];

// 기술명에 맞는 안내 (가장 구체적인 키 우선)
window.versionGuideFor = function (name) {
  const low = String(name || "").trim().toLowerCase();
  if (!low) return null;
  let best = null, bestLen = 0;
  for (const g of window.VERSION_GUIDES) {
    for (const k of g.keys) {
      const re = new RegExp(`(^|[^a-z0-9])${k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}($|[^a-z0-9])`);
      if (re.test(low) && k.length > bestLen) { best = g; bestLen = k.length; }
    }
  }
  return best;
};
