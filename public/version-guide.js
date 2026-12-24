// 기술별 '현재 버전' 확인 방법과 입력 형식 (KISA 공지의 해결 버전 표기와 같은 형식으로 입력해야 자동 비교됨)
// key: 소문자 기술명 또는 그 일부. cmd: 확인 방법, ex: 입력 예, note: 주의할 점
// ps/sh: 버전 점검 스크립트(PowerShell/Bash)에 넣을 명령, pick: 결과에서 버전을 뽑는 정규식(첫 번째 잡힌 그룹)
// parts: 이 자리 수까지만 사용, inApp: 앱 폴더에서 실행해야 하는 명령
// 브라우저(window)와 서버(Node, 자동 보고 처리) 양쪽에서 같은 규칙을 씀
(function (root) {
const WIN_BUILD = "$r = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; \"$($r.CurrentBuild).$($r.UBR)\"";
root.VERSION_GUIDES = [
  { keys: ["node.js", "nodejs", "node"], cmd: "node -v", ps: "node -v", sh: "node -v", ex: "22.13.0", note: "앞의 v는 빼고 세 자리 모두 입력" },
  { keys: ["express"], cmd: "npm ls express", ps: "npm ls express --depth=0", sh: "npm ls express --depth=0", pick: "express@([\\d.]+)", inApp: true, ex: "5.1.0" },
  { keys: ["nodemailer"], cmd: "npm ls nodemailer", ps: "npm ls nodemailer --depth=0", sh: "npm ls nodemailer --depth=0", pick: "nodemailer@([\\d.]+)", inApp: true, ex: "6.9.16" },
  { keys: ["sql.js", "sqlite"], cmd: "sqlite3 --version (또는 앱 정보)", ps: "sqlite3 --version", sh: "sqlite3 --version", ex: "3.46.1" },
  { keys: ["postgresql", "postgres"], cmd: "psql --version 또는 SELECT version();", ps: "psql --version", sh: "psql --version", ex: "16.4", note: "KISA도 메이저.마이너 두 자리(16.16)로 표기" },
  { keys: ["mysql"], cmd: "mysql --version", ps: "mysql --version", sh: "mysql --version", pick: ["Distrib ([\\d.]+)", "Ver ([\\d.]+)"], ex: "8.0.40" },
  { keys: ["mariadb"], cmd: "mariadb --version", ps: "mariadb --version", sh: "mariadb --version", pick: ["Distrib ([\\d.]+)", "from ([\\d.]+)"], ex: "10.11.10" },
  { keys: ["mongodb"], cmd: "mongod --version", ps: "mongod --version", sh: "mongod --version", pick: "db version v([\\d.]+)", ex: "7.0.14" },
  { keys: ["redis"], cmd: "redis-server --version", ps: "redis-server --version", sh: "redis-server --version", pick: "v=([\\d.]+)", ex: "7.2.5" },
  { keys: ["nginx"], cmd: "nginx -v", ps: "nginx -v", sh: "nginx -v", pick: "nginx/([\\d.]+)", ex: "1.26.0", note: "NGINX Plus는 R36 대신 37.0.8.1 같은 숫자 버전으로 입력" },
  { keys: ["apache tomcat", "tomcat"], cmd: "bin/version.sh (version.bat)", ps: "& \"$env:CATALINA_HOME\\bin\\version.bat\"", sh: "sh \"$CATALINA_HOME/bin/version.sh\"", pick: "Server number:\\s*([\\d.]+)", parts: 3, ex: "9.0.98" },
  { keys: ["apache http server", "httpd"], cmd: "httpd -v (apachectl -v)", ps: "httpd -v", sh: "httpd -v 2>/dev/null || apache2 -v", pick: "Apache/([\\d.]+)", ex: "2.4.62" },
  { keys: ["openssl"], cmd: "openssl version", ps: "openssl version", sh: "openssl version", pick: "OpenSSL (\\d+\\.\\d+\\.\\d+[a-z]{0,2})", ex: "3.0.15", note: "1.1.1w처럼 끝 글자가 있으면 글자까지 입력" },
  { keys: ["php"], cmd: "php -v", ps: "php -v", sh: "php -v", pick: "PHP ([\\d.]+)", ex: "8.3.14" },
  { keys: ["python", "파이썬"], cmd: "python --version", ps: "python --version", sh: "python3 --version", pick: "Python ([\\d.]+)", ex: "3.11.9", note: "3.11이 아니라 끝자리까지 입력" },
  { keys: ["java", "jdk", "jre", "openjdk"], cmd: "java -version", ps: "java -version", sh: "java -version", pick: "version \"([\\d._]+)", ex: "17.0.13", note: "Java 8은 1.8.0_431 대신 8u431 → KISA 표기(1.8.0)와 맞춰 1.8.0.431로 입력" },
  { keys: ["docker"], cmd: "docker version (Engine 버전)", ps: "docker version --format '{{.Server.Version}}'", sh: "docker version --format '{{.Server.Version}}'", ex: "27.3.1", note: "Docker Desktop을 쓰면 Desktop 버전(4.36.0)을 기술명 'Docker Desktop'으로 따로 등록" },
  { keys: ["kubernetes", "kubectl"], cmd: "kubectl version", ps: "kubectl version", sh: "kubectl version", pick: ["Server Version: v([\\d.]+)", "Client Version: v([\\d.]+)"], ex: "1.31.2" },
  { keys: ["linux kernel", "linux", "커널"], cmd: "uname -r", sh: "uname -r", ex: "6.8.0", note: "6.8.0-45-generic이면 앞의 6.8.0만" },
  { keys: ["windows server", "windows 10", "windows 11", "windows"], cmd: "winver (빌드 번호)", ps: WIN_BUILD, ex: "20348.2849",
    note: "KISA·MS 공지는 OS 빌드 번호로 표기. '2022' 같은 연도로는 자동 계산이 안 됨. 10.0.20348.2849에서 뒤의 20348.2849만 입력" },
  { keys: ["iis", "windows iis", "microsoft iis"], cmd: "winver (IIS는 OS 빌드를 따라감)", ps: WIN_BUILD, ex: "17763.6532", note: "IIS 버전(10.0)이 아니라 OS 빌드 번호로 입력" },
  { keys: [".net framework"], cmd: "레지스트리 Release 값 또는 파일 버전", ex: "4.8.9290.0" },
  { keys: ["sql server", "mssql"], cmd: "SELECT @@VERSION;", ps: "sqlcmd -h -1 -Q \"SET NOCOUNT ON; SELECT SERVERPROPERTY('ProductVersion')\"", ex: "16.0.4165.4", note: "연도(2022)가 아니라 빌드 번호로 입력" },
  { keys: ["exchange"], cmd: "Get-ExchangeServer | fl AdminDisplayVersion", ps: "(Get-Command ExSetup.exe).FileVersionInfo.ProductVersion", ex: "15.2.1544.14" },
  { keys: ["chrome", "크롬"], cmd: "chrome://version", ps: "(Get-Item \"$env:ProgramFiles\\Google\\Chrome\\Application\\chrome.exe\").VersionInfo.ProductVersion", sh: "google-chrome --version", ex: "131.0.6778.86" },
  { keys: ["geforce", "quadro", "rtx", "gtx", "nvidia t1000", "nvidia t400", "nvidia t600", "nvidia t1200", "nvidia t2000", "nvidia 그래픽 드라이버", "nvidia 드라이버", "엔비디아 드라이버", "엔비디아 그래픽 드라이버", "nvidia driver", "nvidia gpu driver", "nvidia graphics driver", "nvidia display driver"], cmd: "nvidia-smi", ps: "nvidia-smi --query-gpu=driver_version --format=csv,noheader", sh: "nvidia-smi --query-gpu=driver_version --format=csv,noheader", pick: "(\\d{3}\\.\\d+(?:\\.\\d+)?)", ex: "616.92" },
  { keys: ["fortios", "fortigate", "fortinet"], cmd: "get system status", ex: "7.4.5" },
  { keys: ["pan-os", "palo alto"], cmd: "show system info", ex: "10.2.12-h6", note: "뒤의 -h6(핫픽스)까지 입력" },
  { keys: ["gitlab"], cmd: "관리자 > 도움말 또는 /help", sh: "cat /opt/gitlab/embedded/service/gitlab-rails/VERSION", ex: "17.5.2" },
  { keys: ["jenkins"], cmd: "화면 오른쪽 아래 버전", ex: "2.479.2" },
  { keys: ["spring"], cmd: "pom.xml / build.gradle의 의존성 버전", ex: "6.1.14" },
  { keys: ["log4j"], cmd: "의존성 버전", ex: "2.24.1" },
  { keys: ["vmware", "esxi", "vcenter"], cmd: "vSphere Client > 정보", sh: "vmware -v", ex: "8.0.3" }
];

// 기술명에 맞는 안내 (가장 구체적인 키 우선)
root.versionGuideFor = function (name) {
  const low = String(name || "").trim().toLowerCase();
  if (!low) return null;
  let best = null, bestLen = 0;
  for (const g of root.VERSION_GUIDES) {
    for (const k of g.keys) {
      const re = new RegExp(`(^|[^a-z0-9])${k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}($|[^a-z0-9])`);
      if (re.test(low) && k.length > bestLen) { best = g; bestLen = k.length; }
    }
  }
  return best;
};

// 점검 스크립트 결과(한 줄)에서 KISA 비교용 버전 뽑기
root.pickVersion = function (guide, raw) {
  let txt = String(raw || "").replace(/(\d)_(\d)/g, "$1.$2"); // Java 1.8.0_431 → 1.8.0.431
  let m = null;
  for (const re of [].concat(guide?.pick || [])) {
    const r = new RegExp(re).exec(txt);
    if (r) { m = r.slice(1).find(Boolean) || null; if (m) break; }
  }
  // 명령이 실패한 출력(경로·URL 속 숫자)을 버전으로 오인하지 않도록, 지정 패턴이 없을 때 오류 문구가 있으면 버림
  if (!m && /error|not recognized|not found|no such file|cannot find|denied|is not|찾을 수 없/i.test(txt)) return "";
  if (!m) m = (txt.match(/\d+(?:\.\d+)+/) || [])[0] || null;
  if (!m) return "";
  if (/[a-z]/i.test(m)) return m; // OpenSSL 1.1.1w처럼 글자까지 비교하는 버전
  let parts = m.split(".").filter(x => x !== "").map(Number);
  if (guide?.parts) parts = parts.slice(0, guide.parts);
  return parts.join(".");
};

// 스크립트에 넣는 이름·주소 안전 처리 (명령 주입 방지)
//  - 줄바꿈 등 제어 문자는 공백으로 (주석 줄을 끊고 명령을 끼워 넣지 못하게)
//  - PowerShell은 ' 외에 ‘ ’ ‚ ‛ 도 작은따옴표로 취급하므로 모두 두 번 써서 이스케이프
const oneLine = (v) => String(v ?? "").replace(/[\u0000-\u001f\u007f\u0085\u2028\u2029]/g, " ");
const psQuote = (v) => `'${oneLine(v).replace(/['\u2018\u2019\u201a\u201b]/g, "$&$&")}'`;
const shQuote = (v) => `'${oneLine(v).replace(/'/g, `'\\''`)}'`;
root.scriptQuote = { oneLine, psQuote, shQuote };

// 시스템의 기술 목록으로 버전 점검 스크립트 만들기 (kind: "ps" | "sh")
root.buildVersionScript = function (sysName, techs, kind) {
  const q = (v) => kind === "ps" ? psQuote(v) : shQuote(v);
  const lines = kind === "ps"
    ? [`# Security Watch 버전 점검: ${oneLine(sysName)}`, "# 이 서버의 PowerShell에서 실행한 뒤, 출력된 SW| 줄을 전부 복사해 붙여넣으세요.",
       "function SW($n, [scriptblock]$b) { try { $v = (& $b 2>&1 | Out-String) -replace '\\s+', ' ' } catch { $v = '' }; \"SW|$n|$($v.Trim())\" }"]
    : [`# Security Watch 버전 점검: ${oneLine(sysName)}`, "# 이 서버의 셸에서 실행한 뒤, 출력된 SW| 줄을 전부 복사해 붙여넣으세요.",
       "sw() { v=$(eval \"$2\" 2>&1 | tr '\\n' ' '); echo \"SW|$1|$v\"; }"];
  const manual = [];
  for (const t of techs) {
    const name = String(t.name || "").trim();
    if (!name) continue;
    const g = root.versionGuideFor(name);
    const cmd = g?.[kind];
    if (!cmd) { manual.push(name); continue; }
    if (g.inApp) lines.push(`# ${oneLine(name)}: 앱 폴더(package.json이 있는 곳)에서 실행해야 합니다.`);
    lines.push(kind === "ps" ? `SW ${q(name)} { ${cmd} }` : `sw ${q(name)} ${q(cmd)}`);
  }
  if (manual.length) lines.push(`# 자동 점검 명령이 없어 직접 입력해야 하는 기술: ${oneLine(manual.join(", "))}`);
  return { script: lines.join("\n"), manual };
};

// 매일 자동으로 버전을 보고하는 에이전트 설치 스크립트 (이 서버에서 관리자 권한으로 한 번 실행)
root.buildAgentInstaller = function (sysName, techs, kind, url, token) {
  const { script } = root.buildVersionScript(sysName, techs, kind);
  const body = script.split("\n").filter(l => !l.startsWith("# Security Watch 버전 점검") && !l.includes("출력된 SW| 줄을"));
  const fn = body.shift(); // SW / sw 함수 정의
  if (kind === "ps") {
    const agent = [
      `# Security Watch 버전 자동 보고 에이전트: ${oneLine(sysName)}`,
      `$SW_URL = ${psQuote(url)}`,
      `$SW_TOKEN = ${psQuote(token)}`,
      `$SW_APP_DIR = ''  # npm 패키지(Express 등)를 점검하려면 앱 폴더 경로를 적으세요`,
      fn,
      "if ($SW_APP_DIR) { Set-Location $SW_APP_DIR }",
      "$out = @(", ...body, ") -join \"`n\"",
      "Invoke-RestMethod -Uri $SW_URL -Method Post -Headers @{ 'X-SW-Token' = $SW_TOKEN } -ContentType 'text/plain; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($out)) -TimeoutSec 30"
    ].join("\n");
    return [
      "# Security Watch 자동 보고 설치 (관리자 PowerShell에서 한 번 실행)",
      "# 매일 09:00에 이 서버의 버전을 Security Watch로 보냅니다. 지금 한 번 바로 보냅니다.",
      "$dir = \"$env:ProgramData\\SecurityWatch\"; New-Item -ItemType Directory -Force $dir | Out-Null",
      "# 폴더 권한을 SYSTEM·관리자만으로 제한 (일반 사용자가 토큰을 읽거나 스크립트를 바꾸지 못하게)",
      "icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null",
      "@'", agent, "'@ | Set-Content -Encoding UTF8 \"$dir\\sw-agent.ps1\"",
      "schtasks /Create /F /SC DAILY /ST 09:00 /TN \"SecurityWatch Agent\" /RU SYSTEM /TR \"powershell.exe -NoProfile -ExecutionPolicy Bypass -File `\"$dir\\sw-agent.ps1`\"\" | Out-Null",
      "& \"$dir\\sw-agent.ps1\""
    ].join("\n");
  }
  const agent = [
    "#!/bin/sh",
    `# Security Watch 버전 자동 보고 에이전트: ${oneLine(sysName)}`,
    `SW_URL=${shQuote(url)}`,
    `SW_TOKEN=${shQuote(token)}`,
    "SW_APP_DIR=''  # npm 패키지(Express 등)를 점검하려면 앱 폴더 경로를 적으세요",
    fn,
    '[ -n "$SW_APP_DIR" ] && cd "$SW_APP_DIR"',
    "OUT=$(", ...body, ")",
    'curl -fsS -m 30 -X POST -H "X-SW-Token: $SW_TOKEN" -H "Content-Type: text/plain; charset=utf-8" --data-binary "$OUT" "$SW_URL"'
  ].join("\n");
  return [
    "# Security Watch 자동 보고 설치 (sudo 권한으로 한 번 실행)",
    "# 매일 09:00에 이 서버의 버전을 Security Watch로 보냅니다. 지금 한 번 바로 보냅니다.",
    "sudo mkdir -p /opt/security-watch",
    "sudo tee /opt/security-watch/sw-agent.sh >/dev/null <<'SWEOF'", agent, "SWEOF",
    "sudo chmod 700 /opt/security-watch/sw-agent.sh",
    "echo '0 9 * * * root /opt/security-watch/sw-agent.sh >/dev/null 2>&1' | sudo tee /etc/cron.d/security-watch >/dev/null",
    "sudo /opt/security-watch/sw-agent.sh"
  ].join("\n");
};
})(typeof window !== "undefined" ? window : globalThis);
