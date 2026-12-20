// 앱 화면에서 바꾸는 설정 (data/settings.json). .env 값이 있으면 화면 설정이 우선
import fs from "node:fs";
import path from "node:path";
import { appHome, writeFileAtomic } from "./paths.js";

const file = process.env.SETTINGS_FILE ? path.resolve(process.env.SETTINGS_FILE) : path.join(appHome, "data", "settings.json");
function read() { try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return {}; } }
function write(v) { writeFileAtomic(file, JSON.stringify(v, null, 2), "utf8"); }

export function getSettings() { return read(); }
export function updateSettings(patch) { const v = { ...read(), ...patch }; write(v); return v; }

// 메일 설정: 화면 설정 → .env 순서
const MAIL_KEYS = ["host", "port", "secure", "user", "pass", "from", "to"];
const ENV = { host: "SMTP_HOST", port: "SMTP_PORT", secure: "SMTP_SECURE", user: "SMTP_USER", pass: "SMTP_PASS", from: "MAIL_FROM", to: "MAIL_TO" };
export function mailConfig() {
  const m = read().mail || {};
  const out = {};
  for (const k of MAIL_KEYS) out[k] = m[k] !== undefined && m[k] !== "" ? m[k] : (process.env[ENV[k]] || "");
  out.port = Number(out.port) || 587;
  out.secure = String(out.secure).toLowerCase() === "true" || out.secure === true;
  out.source = read().mail ? "app" : (process.env.SMTP_HOST ? "env" : "");
  return out;
}
export function mailConfigured(c = mailConfig()) { return Boolean(c.host && c.to && c.from); }
// 화면에 보낼 때는 비밀번호를 숨김
export function mailPublic() {
  const c = mailConfig();
  return { host: c.host, port: c.port, secure: c.secure, user: c.user, from: c.from, to: c.to, hasPass: !!c.pass, source: c.source, configured: mailConfigured(c) };
}
export function saveMail(input) {
  const cur = read().mail || {};
  const s = (v) => String(v ?? "").trim();
  const next = { host: s(input.host), port: s(input.port) || "587", secure: input.secure ? "true" : "false", user: s(input.user),
    // 비밀번호 칸을 비워 두면 기존 값 유지
    pass: input.pass ? String(input.pass) : (cur.pass || ""), from: s(input.from), to: s(input.to) };
  if (next.to && !next.to.split(",").every(x => /^[^\s@]+@[^\s@]+$/.test(x.trim()))) throw new Error("받는 사람 메일 주소 형식이 올바르지 않습니다.");
  updateSettings({ mail: next });
  return mailPublic();
}
