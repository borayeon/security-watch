// 비밀값(메일 비밀번호) 암호화 저장
//  Windows: DPAPI(현재 사용자 범위) - 이 PC의 이 Windows 계정으로만 풀 수 있음. 파일을 복사해 가도 다른 PC·계정에서는 못 풂
//  그 외 OS: AES-256-GCM, 키는 data/.secret-key (권한 600)
// 비밀값은 명령줄 인자가 아니라 표준 입력으로 넘겨 프로세스 목록에 드러나지 않게 함
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { appHome } from "./paths.js";

const ENTROPY = "SecurityWatch.secret.v1"; // DPAPI 추가 엔트로피: 다른 프로그램이 같은 사용자 권한으로 풀어도 이 값 없이는 실패
const cache = new Map(); // 암호문 → 평문 (매번 PowerShell을 띄우지 않도록)

function dpapi(mode, b64) {
  const ps = `Add-Type -AssemblyName System.Security
$in = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())
$e = [Text.Encoding]::UTF8.GetBytes('${ENTROPY}')
$out = [Security.Cryptography.ProtectedData]::${mode}($in, $e, [Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Convert]::ToBase64String($out))`;
  return execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps],
    { input: b64, encoding: "utf8", windowsHide: true, timeout: 30000 }).trim();
}

function keyFile() { return process.env.SECRET_KEY_FILE ? path.resolve(process.env.SECRET_KEY_FILE) : path.join(appHome, "data", ".secret-key"); }
function aesKey() {
  const f = keyFile();
  if (!fs.existsSync(f)) {
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, crypto.randomBytes(32).toString("base64"), { mode: 0o600 });
  }
  return Buffer.from(fs.readFileSync(f, "utf8").trim(), "base64");
}

const useDpapi = () => process.platform === "win32" && process.env.SECRET_BACKEND !== "aes";

export function protect(plain) {
  const text = String(plain ?? "");
  if (!text) return "";
  let enc;
  if (useDpapi()) {
    enc = "dpapi:" + dpapi("Protect", Buffer.from(text, "utf8").toString("base64"));
  } else {
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv("aes-256-gcm", aesKey(), iv);
    const ct = Buffer.concat([c.update(text, "utf8"), c.final()]);
    enc = `aes:${iv.toString("base64")}:${c.getAuthTag().toString("base64")}:${ct.toString("base64")}`;
  }
  cache.set(enc, text);
  return enc;
}

export function unprotect(enc) {
  if (!enc) return "";
  if (cache.has(enc)) return cache.get(enc);
  let text;
  if (enc.startsWith("dpapi:")) {
    if (process.platform !== "win32") throw new Error("Windows에서 암호화한 비밀번호입니다. 메일 설정에서 다시 입력해 주세요.");
    try { text = Buffer.from(dpapi("Unprotect", enc.slice(6)), "base64").toString("utf8"); }
    catch { throw new Error("저장된 메일 비밀번호를 풀 수 없습니다. (다른 PC나 Windows 계정에서 옮겨 온 설정) 메일 설정에서 비밀번호를 다시 입력해 주세요."); }
  } else if (enc.startsWith("aes:")) {
    const [, iv, tag, ct] = enc.split(":");
    try {
      const d = crypto.createDecipheriv("aes-256-gcm", aesKey(), Buffer.from(iv, "base64"));
      d.setAuthTag(Buffer.from(tag, "base64"));
      text = Buffer.concat([d.update(Buffer.from(ct, "base64")), d.final()]).toString("utf8");
    } catch { throw new Error("저장된 메일 비밀번호를 풀 수 없습니다. 메일 설정에서 비밀번호를 다시 입력해 주세요."); }
  } else {
    throw new Error("알 수 없는 암호화 형식입니다.");
  }
  cache.set(enc, text);
  return text;
}
export const secretBackend = () => (useDpapi() ? "Windows DPAPI" : "AES-256-GCM");
