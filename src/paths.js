import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import sea from "node:sea";

export function isSea() {
  try { return sea.isSea(); } catch { return false; }
}

export const codeRoot = typeof __dirname !== "undefined"
  ? path.resolve(__dirname, "..")
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export function getAppHome() {
  if (process.env.SECURITY_WATCH_HOME) return path.resolve(process.env.SECURITY_WATCH_HOME);
  if (isSea()) return path.dirname(process.execPath);
  return codeRoot;
}

export const appHome = getAppHome();

let tmpSeq = 0;
export function writeFileAtomic(filePath, data, encoding) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.tmp.${process.pid}.${++tmpSeq}`;
  try {
    if (encoding !== undefined) fs.writeFileSync(tmpPath, data, encoding);
    else fs.writeFileSync(tmpPath, data);
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try { if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
}
