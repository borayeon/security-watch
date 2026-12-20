import { build } from "esbuild";
import { inject } from "postject";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const buildDir = path.join(root, "build");
const distDir = path.join(root, "dist");

fs.rmSync(buildDir, { recursive: true, force: true });
fs.mkdirSync(buildDir, { recursive: true });
fs.mkdirSync(distDir, { recursive: true });

console.log("[1/5] esbuild로 서버 번들링...");
const bundleFile = path.join(buildDir, "server.cjs");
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
    "import.meta.url": "_importMetaUrl"
  },
  logLevel: "info"
});

console.log("[2/5] Node SEA blob 생성...");
const seaConfig = {
  main: bundleFile,
  output: path.join(buildDir, "sea-prep.blob"),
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
    "public/favicon.svg": path.join(root, "public", "favicon.svg")
  }
};
const seaConfigFile = path.join(buildDir, "sea-config.json");
fs.writeFileSync(seaConfigFile, JSON.stringify(seaConfig, null, 2), "utf8");
execFileSync(process.execPath, ["--experimental-sea-config", seaConfigFile], { stdio: "inherit" });

console.log("[3/5] Node SEA 서버 실행 파일 조립 (postject)...");
const serverExe = path.join(buildDir, "security-watch-server.exe");
fs.copyFileSync(process.execPath, serverExe);
const blob = fs.readFileSync(seaConfig.output);
await inject(serverExe, "NODE_SEA_BLOB", blob, {
  sentinelFuse: "NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2",
  overwrite: true
});

console.log("[4/5] 서버 바이너리 GZip 압축...");
const serverGz = path.join(buildDir, "server.exe.gz");
fs.writeFileSync(serverGz, zlib.gzipSync(fs.readFileSync(serverExe), { level: 6 }));

console.log("[5/5] Windows GUI 트레이 실행 파일 컴파일 (Security-Watch.exe)...");
const csc = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe";
if (!fs.existsSync(csc)) {
  throw new Error(`.NET Framework csc.exe를 찾을 수 없습니다: ${csc}`);
}
const builtExe = path.join(buildDir, "Security-Watch.exe");
const outExe = path.join(distDir, "Security-Watch.exe");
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
  path.join(root, "scripts", "TrayLauncher.cs")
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
