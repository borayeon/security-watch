// 공용 폴더 모드: 여러 팀원이 같은 폴더(공유 드라이브)의 프로그램을 각자 PC에서 실행할 때
// - 저장할 때 잠금 파일(data/.lock)로 한 번에 한 PC만 쓰게 하고
// - 저장 직전에 최신 파일을 다시 읽어 내 변경만 얹어서 다른 사람 변경을 덮어쓰지 않게 함
// 켜는 법: .env SHARED_MODE=on (공유 폴더를 \\서버\공유 경로로 실행하면 자동으로 켜짐)
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { appHome } from "./paths.js";

const flag = String(process.env.SHARED_MODE || "auto").trim().toLowerCase();
export const sharedMode = ["on", "true", "1", "yes"].includes(flag) ||
  (!["off", "false", "0", "no"].includes(flag) && /^(\\\\|\/\/)/.test(appHome));

const userName = (() => {
  if (process.env.SW_USER) return process.env.SW_USER; // 시험용
  try { return os.userInfo().username; } catch { return process.env.USERNAME || "unknown"; }
})();
const hostName = process.env.SW_HOST || os.hostname() || process.env.COMPUTERNAME || "PC";

// 변경자 표시용 Windows 계정 이름 (공용 모드에서만 기록)
export const actor = () => (sharedMode ? userName : "");
// 이 PC·사용자 식별 (메일 발송 담당 PC 지정용)
export const pcId = () => `${hostName}\\${userName}`;
export const hostLabel = () => hostName;

/* ───────── 잠금 ───────── */
const lockFile = path.join(appHome, "data", ".lock");
const LOCK_WAIT_MS = Number(process.env.SHARED_LOCK_WAIT_MS) || 10000;
const LOCK_STALE_MS = 30000; // 이보다 오래된 잠금은 꺼진 PC가 남긴 것으로 보고 치움
const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
export const sleepSync = (ms) => Atomics.wait(sleepBuf, 0, 0, ms);

let depth = 0;
export class LockBusyError extends Error {}

function tryAcquire() {
  try {
    const fd = fs.openSync(lockFile, "wx");
    try { fs.writeSync(fd, JSON.stringify({ pc: pcId(), pid: process.pid, at: new Date().toISOString() })); } finally { fs.closeSync(fd); }
    return true;
  } catch (err) {
    if (err.code === "ENOENT") { fs.mkdirSync(path.dirname(lockFile), { recursive: true }); return false; }
    if (err.code !== "EEXIST" && err.code !== "EPERM" && err.code !== "EBUSY" && err.code !== "EACCES") throw err;
    // 오래된 잠금 치우기: 이름을 바꿔 옮기면 여러 PC가 동시에 치우려 해도 한 곳만 성공
    try {
      const st = fs.statSync(lockFile);
      if (Date.now() - st.mtimeMs > LOCK_STALE_MS) {
        const moved = `${lockFile}.stale.${hostName}.${process.pid}`;
        fs.renameSync(lockFile, moved);
        let who = "";
        try { who = JSON.parse(fs.readFileSync(moved, "utf8")).pc || ""; } catch {}
        try { fs.unlinkSync(moved); } catch {}
        console.warn(`[SHARED] 오래된 저장 잠금을 치웠습니다${who ? ` (${who})` : ""}.`);
      }
    } catch {}
    return false;
  }
}

export function lockHolder() {
  try { return JSON.parse(fs.readFileSync(lockFile, "utf8")); } catch { return null; }
}

// fn을 잠금 안에서 실행 (같은 프로세스 안에서는 겹쳐 불러도 됨). 공용 모드가 아니면 그냥 실행
export function withLock(fn, { waitMs = LOCK_WAIT_MS } = {}) {
  if (!sharedMode || depth > 0) {
    depth++;
    try { return fn(); } finally { depth--; }
  }
  const until = Date.now() + waitMs;
  let delay = 20;
  while (!tryAcquire()) {
    if (Date.now() > until) {
      const h = lockHolder();
      throw new LockBusyError(`다른 PC가 저장 중이라 잠시 후 다시 시도합니다${h?.pc ? ` (${h.pc})` : ""}.`);
    }
    sleepSync(delay);
    delay = Math.min(200, delay * 2);
  }
  depth++;
  try { return fn(); }
  finally {
    depth--;
    try { fs.unlinkSync(lockFile); } catch {}
  }
}

// 파일 상태 표시 (바뀌었는지 비교용)
export function fileStamp(file) {
  try { const s = fs.statSync(file); return `${Math.floor(s.mtimeMs)}:${s.size}`; } catch { return ""; }
}
