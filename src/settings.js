// 앱 화면에서 바꾸는 설정 (data/settings.json). .env 값이 있으면 화면 설정이 우선
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { appHome, writeFileAtomic } from "./paths.js";
import { protect, unprotect, secretBackend } from "./secret.js";
import { sharedMode, withLock, pcId } from "./shared.js";

const file = process.env.SETTINGS_FILE ? path.resolve(process.env.SETTINGS_FILE) : path.join(appHome, "data", "settings.json");
// 공용 폴더 모드: 메일 설정(암호화한 비밀번호 포함)과 '이 PC' 설정은 PC별 로컬 파일에 따로 저장
// (Windows 암호화(DPAPI)는 암호화한 PC·사용자만 풀 수 있어 공용 파일에 두면 다른 PC에서 못 씀)
const LOCAL_KEYS = ["mail", "localSystemId", "localAppDir"];
const localDir = process.env.LOCAL_DATA_DIR ? path.resolve(process.env.LOCAL_DATA_DIR)
  : path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), ".config"), "SecurityWatch");
const localFile = path.join(localDir, "settings.json");
const readJson = (p) => { try { return JSON.parse(fs.readFileSync(p, "utf8")); } catch { return {}; } };
const pick = (o, keys, keep) => Object.fromEntries(Object.entries(o).filter(([k]) => keys.includes(k) === keep));
let localMigrated = false;
// 처음 공용 모드로 켠 PC: 공용 파일에 있던 메일·이 PC 설정을 로컬로 옮김 (비밀번호를 풀 수 있는 PC만)
function migrateLocal() {
  if (localMigrated || fs.existsSync(localFile)) { localMigrated = true; return; }
  localMigrated = true;
  withLock(() => {
    const shared = readJson(file);
    const mine = pick(shared, LOCAL_KEYS, true);
    if (!Object.keys(mine).length) return;
    if (mine.mail?.passEnc) { try { unprotect(mine.mail.passEnc); } catch { return; } } // 다른 PC의 설정
    writeFileAtomic(localFile, JSON.stringify(mine, null, 2), "utf8");
    const rest = pick(shared, LOCAL_KEYS, false);
    if (mine.mail && !rest.mailSender) rest.mailSender = pcId();
    writeFileAtomic(file, JSON.stringify(rest, null, 2), "utf8");
    console.log(`[SHARED] 메일·이 PC 설정을 이 PC 전용 파일로 옮겼습니다: ${localFile}`);
  });
}
function rawRead() {
  if (!sharedMode) return readJson(file);
  migrateLocal();
  return { ...pick(readJson(file), LOCAL_KEYS, false), ...pick(readJson(localFile), LOCAL_KEYS, true) };
}
// 예전 형식(비밀번호 평문 저장)을 발견하면 암호화해서 다시 저장
let migrated = false;
function read() {
  const v = rawRead();
  if (!migrated && v.mail && typeof v.mail.pass === "string") {
    migrated = true;
    try {
      const { pass, ...rest } = v.mail;
      v.mail = { ...rest, passEnc: pass ? protect(pass) : "" };
      write(v);
      console.log(`[SETTINGS] 메일 비밀번호를 암호화해 저장했습니다. (${secretBackend()})`);
    } catch (err) { console.warn("[SETTINGS] 메일 비밀번호 암호화 실패:", err.message); }
  }
  return v;
}
function write(v) {
  if (!sharedMode) { writeFileAtomic(file, JSON.stringify(v, null, 2), "utf8"); return; }
  writeFileAtomic(localFile, JSON.stringify(pick(v, LOCAL_KEYS, true), null, 2), "utf8");
  // 공용 파일은 잠금 안에서 최신 내용을 다시 읽어 바뀐 값만 반영
  withLock(() => {
    const cur = readJson(file);
    const next = { ...pick(cur, LOCAL_KEYS, false), ...pick(v, LOCAL_KEYS, false) };
    if (JSON.stringify(next) !== JSON.stringify(cur)) writeFileAtomic(file, JSON.stringify(next, null, 2), "utf8");
  });
}

export function getSettings() { return read(); }
export function updateSettings(patch) {
  if (!sharedMode) { const v = { ...read(), ...patch }; write(v); return v; }
  return withLock(() => { const v = { ...read(), ...patch }; write(v); return v; });
}

// 공용 모드에서 알림 메일을 보내는 PC (한 대만 보내야 같은 메일이 여러 번 가지 않음)
export function isMailSender() { return !sharedMode || read().mailSender === pcId(); }
export function sharedSettingsInfo() {
  const sender = read().mailSender || "";
  return { mailSender: sender, isMailSender: !!sender && sender === pcId(), localSettingsFile: localFile };
}

// 메일 설정: 화면 설정 → .env 순서
const MAIL_KEYS = ["host", "port", "secure", "user", "pass", "from", "to"];
const ENV = { host: "SMTP_HOST", port: "SMTP_PORT", secure: "SMTP_SECURE", user: "SMTP_USER", pass: "SMTP_PASS", from: "MAIL_FROM", to: "MAIL_TO" };
export function mailConfig() {
  const m = read().mail || {};
  const out = {};
  const own = { ...m };
  delete own.pass;
  if (m.passEnc) { try { own.pass = unprotect(m.passEnc); } catch (err) { out.passError = err.message; } }
  for (const k of MAIL_KEYS) out[k] = own[k] !== undefined && own[k] !== "" ? own[k] : (process.env[ENV[k]] || "");
  out.port = Number(out.port) || 587;
  out.secure = String(out.secure).toLowerCase() === "true" || out.secure === true;
  out.source = read().mail ? "app" : (process.env.SMTP_HOST ? "env" : "");
  return out;
}
export function mailConfigured(c = mailConfig()) { return Boolean(c.host && c.to && c.from); }
// 화면에 보낼 때는 비밀번호를 숨김
export function mailPublic() {
  const c = mailConfig();
  const m = read().mail || {};
  return { host: c.host, port: c.port, secure: c.secure, user: c.user, from: c.from, to: c.to, hasPass: !!(c.pass || m.passEnc), source: c.source,
    configured: mailConfigured(c), encrypted: !!m.passEnc, backend: secretBackend(), passError: c.passError || "",
    envPlainPass: !!process.env.SMTP_PASS, // .env에 비밀번호가 평문으로 있으면 화면에서 경고
    shared: sharedMode, ...(sharedMode ? sharedSettingsInfo() : {}) };
}
export function saveMail(input) {
  const cur = read().mail || {};
  const s = (v) => String(v ?? "").trim();
  const next = { host: s(input.host), port: s(input.port) || "587", secure: input.secure ? "true" : "false", user: s(input.user),
    // 비밀번호는 암호화해서만 저장. 칸을 비워 두면 기존 값 유지
    passEnc: input.pass ? protect(String(input.pass)) : (cur.passEnc || ""), from: s(input.from), to: s(input.to) };
  if (next.to && !next.to.split(",").every(x => /^[^\s@]+@[^\s@]+$/.test(x.trim()))) throw new Error("받는 사람 메일 주소 형식이 올바르지 않습니다.");
  const patch = { mail: next };
  if (sharedMode) {
    const sender = read().mailSender || "";
    if (input.sendFromHere === true || (!sender && input.sendFromHere !== false && mailConfigured(next))) patch.mailSender = pcId();
    else if (input.sendFromHere === false && sender === pcId()) patch.mailSender = "";
  }
  updateSettings(patch);
  return mailPublic();
}
