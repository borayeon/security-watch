// 앱 화면에서 바꾸는 설정 (data/settings.json). .env 값이 있으면 화면 설정이 우선
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { appHome, writeFileAtomic } from "./paths.js";
import { protect, unprotect, secretBackend } from "./secret.js";
import { sharedMode, withLock, pcId, sleepSync } from "./shared.js";

const file = process.env.SETTINGS_FILE ? path.resolve(process.env.SETTINGS_FILE) : path.join(appHome, "data", "settings.json");
// 공용 폴더 모드: 메일 설정(암호화한 비밀번호 포함)과 '이 PC' 설정은 PC별 로컬 파일에 따로 저장
// (Windows 암호화(DPAPI)는 암호화한 PC·사용자만 풀 수 있어 공용 파일에 두면 다른 PC에서 못 씀)
const LOCAL_KEYS = ["mail", "webhook", "localSystemId", "localAppDir", "certWatch", "reportOn"]; // certWatch · reportOn: 추가 기능(인증서 만료일 · 보고서)을 이 PC에서 켰는지
const localDir = process.env.LOCAL_DATA_DIR ? path.resolve(process.env.LOCAL_DATA_DIR)
  : path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), ".config"), "SecurityWatch");
const localFile = path.join(localDir, "settings.json");
// 공유 폴더에서 잠깐 읽지 못한 것을 '설정 없음'으로 보면 저장할 때 다른 값이 지워지므로, 몇 번 다시 읽음
// 그래도 안 되면 화면에는 마지막으로 읽은 값을 쓰고, 저장하려던 것이면(strict) 저장하지 않음
const lastGood = new Map();
function readJson(p, strict = false) {
  let text;
  for (let i = 0; ; i++) {
    try { text = fs.readFileSync(p, "utf8"); break; }
    catch (err) {
      if (err.code === "ENOENT") return {};
      if (i < 4) { sleepSync(40 * (i + 1)); continue; }
      if (strict) throw new Error(`설정 파일을 읽지 못해 저장하지 않았습니다. 잠시 후 다시 시도해 주세요. (${err.code || err.message})`);
      return structuredClone(lastGood.get(p) || {});
    }
  }
  try { const v = JSON.parse(text) || {}; lastGood.set(p, v); return structuredClone(v); } catch { return {}; }
}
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
    for (const enc of [mine.mail?.passEnc, mine.webhook?.urlEnc]) if (enc) { try { unprotect(enc); } catch { return; } } // 다른 PC의 설정
    writeFileAtomic(localFile, JSON.stringify(mine, null, 2), "utf8");
    const rest = pick(shared, LOCAL_KEYS, false);
    if (mine.mail && !rest.mailSender) rest.mailSender = pcId();
    if (mine.webhook?.on && !rest.webhookSender) rest.webhookSender = pcId();
    writeFileAtomic(file, JSON.stringify(rest, null, 2), "utf8");
    console.log(`[SHARED] 메일·이 PC 설정을 이 PC 전용 파일로 옮겼습니다: ${localFile}`);
  });
}
function rawRead(strict) {
  if (!sharedMode) return readJson(file, strict);
  migrateLocal();
  return { ...pick(readJson(file, strict), LOCAL_KEYS, false), ...pick(readJson(localFile, strict), LOCAL_KEYS, true) };
}
// 예전 형식(비밀번호 평문 저장)을 발견하면 암호화해서 다시 저장
let migrated = false;
function read(strict = false) {
  const v = rawRead(strict);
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
    const cur = readJson(file, true);
    const next = { ...pick(cur, LOCAL_KEYS, false), ...pick(v, LOCAL_KEYS, false) };
    if (JSON.stringify(next) !== JSON.stringify(cur)) writeFileAtomic(file, JSON.stringify(next, null, 2), "utf8");
  });
}

export function getSettings() { return read(); }
// patch: 바꿀 값, 또는 지금 값을 받아 바꿀 값을 돌려주는 함수 (목록처럼 읽고 고쳐 쓰는 값은 함수로: 잠금 안에서 최신 값을 읽음)
export function updateSettings(patch) {
  return withLock(() => {
    const cur = read(true);
    const v = { ...cur, ...(typeof patch === "function" ? patch(cur) : patch) };
    write(v);
    return v;
  });
}

// 공용 모드에서 알림 메일을 보내는 PC (한 대만 보내야 같은 메일이 여러 번 가지 않음)
export function isMailSender() { return !sharedMode || read().mailSender === pcId(); }
export function sharedSettingsInfo() {
  const sender = read().mailSender || "";
  return { mailSender: sender, isMailSender: !!sender && sender === pcId(), localSettingsFile: localFile };
}

// 추가 기능: Discord 알림(웹훅). 처음에는 꺼져 있고, 켠 PC가 보냄 (공용 모드에서는 마지막에 켠 한 대: webhookSender)
// 주소에 토큰이 들어 있어 비밀번호처럼 암호화해서만 저장하고, 화면·로그·오류 문구에 주소를 남기지 않음
// 주소는 화면 설정 → .env의 WEBHOOK_URL 순서. 쉼표로 여러 개
function parseWebhooks(text) {
  return String(text || "").split(",").map(x => x.trim()).filter(Boolean).map(x => {
    let u = null;
    try { u = new URL(x); } catch {}
    const local = u?.protocol === "http:" && ["127.0.0.1", "localhost"].includes(u.hostname);
    if (!u || (u.protocol !== "https:" && !local)) throw new Error("웹훅 주소는 https://로 시작해야 합니다.");
    return u.href;
  });
}
const hasWebhook = (w) => !!(w?.urlEnc || String(process.env.WEBHOOK_URL || "").trim());
export function webhookConfigured() { const w = read().webhook; return w?.on === true && hasWebhook(w); }
export function webhookSender() { return read().webhookSender || ""; }
export function isWebhookSender() { return !sharedMode || webhookSender() === pcId(); }
export function webhookUrls() {
  const enc = read().webhook?.urlEnc;
  let text = process.env.WEBHOOK_URL;
  if (enc) { try { text = unprotect(enc); } catch { throw new Error("저장된 웹훅 주소를 풀 수 없습니다. 주소를 다시 입력해 주세요."); } }
  return parseWebhooks(text);
}
// 화면에는 주소를 보내지 않음
export function webhookPublic() {
  const w = read().webhook || {}, ready = hasWebhook(w);
  let error = "";
  if (w.on && ready) { try { webhookUrls(); } catch (err) { error = err.message; } }
  return { on: w.on === true && (!ready || isWebhookSender()), saved: !!w.urlEnc, ready, error, backend: secretBackend(),
    shared: sharedMode, sender: sharedMode ? webhookSender() : "", isSender: isWebhookSender() };
}
export function saveWebhook(input) {
  const url = String(input.url ?? "").trim();
  const urlEnc = url ? protect(parseWebhooks(url).join(",")) : "";
  updateSettings(cur => {
    const w = { ...cur.webhook };
    if (typeof input.on === "boolean") w.on = input.on;
    if (urlEnc) w.urlEnc = urlEnc;
    else if (input.clear === true) delete w.urlEnc;
    const patch = { webhook: w };
    if (sharedMode) {
      if (w.on && hasWebhook(w)) patch.webhookSender = pcId();
      else if (cur.webhookSender === pcId()) patch.webhookSender = "";
    }
    return patch;
  });
  return webhookPublic();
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
