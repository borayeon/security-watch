import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import sea from "node:sea";
import os from "node:os";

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
const tmpTag = `${String(os.hostname() || "pc").replace(/[^\w-]/g, "")}.${process.pid}`; // 공유 폴더에서 다른 PC와 임시 파일 이름이 겹치지 않게
const pause = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
export function writeFileAtomic(filePath, data, encoding) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.tmp.${tmpTag}.${++tmpSeq}`;
  try {
    if (encoding !== undefined) fs.writeFileSync(tmpPath, data, encoding);
    else fs.writeFileSync(tmpPath, data);
    // 공유 폴더에서는 다른 PC가 파일을 읽는 순간 바꾸기가 잠깐 실패할 수 있어 몇 번 다시 시도
    for (let i = 0; ; i++) {
      try { fs.renameSync(tmpPath, filePath); break; }
      catch (err) {
        if (i >= 8 || !["EPERM", "EBUSY", "EACCES"].includes(err.code)) throw err;
        pause(50 * (i + 1));
      }
    }
  } catch (err) {
    try { if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
}
