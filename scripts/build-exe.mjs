import { build } from "esbuild";
import { inject } from "postject";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import crypto from "node:crypto";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const appVersion = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")).version;
const now = new Date();
const buildTime = new Date(now - now.getTimezoneOffset() * 60000).toISOString().slice(0, 16).replace("T", " ");
const buildDir = path.join(root, "build");
const distDir = path.join(root, "dist");

// 단계별 실행 파일 3개를 같은 소스로 만듦. 단계 번호(__SW_EDITION__)를 상수로 박아 넣고
// 그 단계에 없는 기능(2단계: localcheck.js, 3단계: receiver.js)은 번들에서 아예 빠지게 함
//   node scripts/build-exe.mjs        → 3개 모두
//   node scripts/build-exe.mjs 1 3    → 지정한 단계만
const EDITIONS = {
  1: { file: "Security-Watch-1-Standalone.exe", label: "1단계 · 단독" },
  2: { file: "Security-Watch-2-Site.exe", label: "2단계 · 사이트별" },
  3: { file: "Security-Watch-3-Hub.exe", label: "3단계 · 중앙 수집" }
};
const wanted = process.argv.slice(2).map(Number).filter(n => EDITIONS[n]);
const list = wanted.length ? wanted : [1, 2, 3];

fs.rmSync(buildDir, { recursive: true, force: true });
fs.mkdirSync(buildDir, { recursive: true });
fs.mkdirSync(distDir, { recursive: true });

// 번들에 들어가면 안 되는 코드 표식 (빌드 후 검사)
const MUST_NOT = {
  1: ["/api/agent/report", "/api/local-check", "issueToken"],
  2: ["/api/agent/report", "issueToken"],
  3: []
};

for (const edition of list) {
  await buildEdition(edition);
}
console.log(`\n모든 빌드 완료: ${list.map(n => path.join(distDir, EDITIONS[n].file)).join(", ")}`);

async function buildEdition(edition) {
const { file, label } = EDITIONS[edition];
const eDir = path.join(buildDir, `e${edition}`);
fs.mkdirSync(eDir, { recursive: true });
console.log(`\n===== ${label} (${file}) =====`);
console.log("[1/5] esbuild로 서버 번들링...");
const bundleFile = path.join(eDir, "server.cjs");
await build({
  entryPoints: [path.join(root, "src", "server.js")],
  bundle: true,
  platform: "node",
  target: "node22",
  format: "cjs",
  outfile: bundleFile,
  banner: {
    js: "const _importMetaUrl = require('node:url').pathToFileURL(__filename).href;"
  },
  define: {
    "import.meta.url": "_importMetaUrl",
    __SW_EDITION__: String(edition),
    __SW_VERSION__: JSON.stringify(appVersion),
    __SW_BUILD__: JSON.stringify(buildTime),
    // 프로그램 자신 점검용: exe에 묶인 라이브러리 버전
    __SW_DEPS__: JSON.stringify(Object.fromEntries(["express", "nodemailer"].map(n => [n, JSON.parse(fs.readFileSync(path.join(root, "node_modules", n, "package.json"), "utf8")).version])))
  },
  minifySyntax: true, // 단계 상수로 죽은 분기를 지워 해당 모듈 import 자체를 없앰
  logLevel: "info"
});

const bundled = fs.readFileSync(bundleFile, "utf8");
const leaked = MUST_NOT[edition].filter(m => bundled.includes(m));
if (leaked.length) throw new Error(`${label} 번들에 들어가면 안 되는 코드가 포함됨: ${leaked.join(", ")}`);
console.log(`  확인: ${label}에 다른 단계 전용 코드 없음`);

console.log("[2/5] Node SEA blob 생성...");
const seaConfig = {
  main: bundleFile,
  output: path.join(eDir, "sea-prep.blob"),
  disableExperimentalSEAWarning: true,
  useCodeCache: false,
  assets: {
    "sql-wasm.wasm": path.join(root, "node_modules", "sql.js", "dist", "sql-wasm.wasm"),
    "systems.example.json": path.join(root, "config", "systems.example.json"),
    "CHANGELOG.md": path.join(root, "CHANGELOG.md"),
    "public/index.html": path.join(root, "public", "index.html"),
    "public/app.js": path.join(root, "public", "app.js"),
    "public/version-guide.js": path.join(root, "public", "version-guide.js"),
    "public/style.css": path.join(root, "public", "style.css"),
    "public/favicon.svg": path.join(root, "public", "favicon.svg"),
    "public/favicon.ico": path.join(root, "public", "favicon.ico"),
    "public/icon-256.png": path.join(root, "public", "icon-256.png")
  }
};
const seaConfigFile = path.join(eDir, "sea-config.json");
fs.writeFileSync(seaConfigFile, JSON.stringify(seaConfig, null, 2), "utf8");
execFileSync(process.execPath, ["--experimental-sea-config", seaConfigFile], { stdio: "inherit" });

console.log("[3/5] Node SEA 서버 실행 파일 조립 (postject)...");
const serverExe = path.join(eDir, "security-watch-server.exe");
fs.copyFileSync(process.execPath, serverExe);
const blob = fs.readFileSync(seaConfig.output);
await inject(serverExe, "NODE_SEA_BLOB", blob, {
  sentinelFuse: "NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2",
  overwrite: true
});

console.log("[4/5] 서버 바이너리 GZip 압축...");
const serverGz = path.join(eDir, "server.exe.gz");
fs.writeFileSync(serverGz, zlib.gzipSync(fs.readFileSync(serverExe), { level: 6 }));

console.log(`[5/5] Windows GUI 트레이 실행 파일 컴파일 (${file})...`);
const csc = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe";
if (!fs.existsSync(csc)) {
  throw new Error(`.NET Framework csc.exe를 찾을 수 없습니다: ${csc}`);
}
const builtExe = path.join(eDir, file);
const outExe = path.join(distDir, file);
// 트레이에도 같은 버전 (exe 속성의 파일 버전에도 표시)
const versionCs = path.join(eDir, "AppVersion.cs");
// 서버 exe의 해시를 미리 박아 두어, 실행할 때마다 35MB 내장 리소스를 (공용 폴더면 네트워크로) 읽고 풀어서 해시를 계산하지 않게 함
const sha = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const serverSha = sha(fs.readFileSync(serverExe));
const serverDir = sha(fs.readFileSync(serverGz)).slice(0, 12);
const serverGzLength = fs.statSync(serverGz).size;
fs.writeFileSync(versionCs, `\ufeff[assembly: System.Reflection.AssemblyVersion("${appVersion}.0")]
[assembly: System.Reflection.AssemblyFileVersion("${appVersion}.0")]
[assembly: System.Reflection.AssemblyInformationalVersion("${appVersion} (빌드 ${buildTime})")]
[assembly: System.Reflection.AssemblyTitle("Security Watch")]
[assembly: System.Reflection.AssemblyProduct("Security Watch")]
namespace SecurityWatchLauncher { internal static class AppInfo { public const string Version = "${appVersion}"; public const string ServerSha256 = "${serverSha}"; public const string ServerDir = "${serverDir}"; public const int ServerGzLength = ${serverGzLength}; } }
`);
execFileSync(csc, [
  "/nologo",
  "/optimize+",
  "/target:winexe",
  `/out:${builtExe}`,
  `/resource:${serverGz},server.exe.gz`,
  `/win32icon:${path.join(root, "assets", "icon.ico")}`,
  `/resource:${path.join(root, "assets", "icon.ico")},app.ico`,
  "/r:System.Windows.Forms.dll",
  "/r:System.Drawing.dll",
  path.join(root, "scripts", "TrayLauncher.cs"),
  path.join(root, "scripts", "AlertWindow.cs"),
  path.join(root, "scripts", "TrayPin.cs"),
  path.join(root, "scripts", "AutoStart.cs"),
  versionCs
], { stdio: "inherit" });

try {
  fs.copyFileSync(builtExe, outExe);
} catch (err) {
  if (err && (err.code === "EBUSY" || err.code === "EPERM")) {
    console.error(`\n[오류] '${outExe}' 파일이 현재 실행 중이어서 덮어쓸 수 없습니다.`);
    console.error(`트레이 아이콘에서 Security Watch를 종료한 뒤 다시 실행하거나 '${builtExe}'를 확인하세요.`);
    process.exit(1);
  }
  throw err;
}

const sizeMb = (fs.statSync(outExe).size / (1024 * 1024)).toFixed(1);
console.log(`\n빌드 완료: ${outExe} (${sizeMb} MB)`);
}
