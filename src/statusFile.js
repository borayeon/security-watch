// 프로그램 폴더(공용 폴더 모드면 공용 폴더)에 엑셀 현황 파일을 자동으로 저장해 두고, 데이터가 바뀌면 새로 고침
// - 가볍게: 15초마다 "바뀌었는지"만 보고, 바뀐 뒤 30초 동안 조용해지면 한 번만 만듦 (수집처럼 여러 번 바뀌는 동안은 기다림)
// - 여러 PC: 마지막으로 만든 데이터 번호를 data\status-xlsx.key에 적어 두어, 먼저 만든 PC가 있으면 다른 PC는 건너뜀
// - 누군가 엑셀로 열어 두면 바꿔 쓸 수 없으니, 그동안은 건너뛰고 2분 뒤 다시 시도
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { appHome } from "./paths.js";

const CHECK_MS = Number(process.env.STATUS_XLSX_CHECK_MS) || 15000;
const QUIET_MS = Number(process.env.STATUS_XLSX_QUIET_MS) || 30000;
const LOCKED_RETRY_MS = 120000;

export const statusFilePath = () => {
  const v = String(process.env.STATUS_XLSX ?? "").trim();
  if (/^(off|0|false|no)$/i.test(v)) return "";
  return v ? path.resolve(appHome, v) : path.join(appHome, "Security-Watch-현황.xlsx");
};

const state = { file: "", lastWritten: "", lastError: "", lockedSince: "" };
export const statusFileInfo = () => ({ ...state, file: statusFilePath() });

// keyFn: 데이터가 같으면 같은 값 (공용 모드는 모든 PC가 같은 값을 보게 됨) · 아직 저장 전이면 ""
// build: 엑셀 파일 Buffer를 만듦
export function startStatusFile({ keyFn, build, keyDir }) {
  const file = statusFilePath();
  if (!file) return () => {};
  const keyFile = path.join(keyDir, "status-xlsx.key");
  let seenKey = "", seenAt = 0, retryAt = 0, busy = false;
  const readKey = () => { try { return fs.readFileSync(keyFile, "utf8").trim(); } catch { return ""; } };

  const tick = () => {
    if (busy) return;
    let key;
    try { key = keyFn(); } catch { return; }
    if (!key) return;
    const now = Date.now();
    if (key !== seenKey) { seenKey = key; seenAt = now; }
    const missing = !fs.existsSync(file);
    if (!missing && now - seenAt < QUIET_MS) return;   // 아직 바뀌는 중
    if (now < retryAt) return;                          // 엑셀로 열려 있어 잠시 쉬는 중
    if (!missing && readKey() === key) return;          // 나 또는 다른 PC가 이미 최신으로 만들어 둠
    busy = true;
    const tmp = `${file}.tmp.${String(os.hostname() || "pc").replace(/[^\w-]/g, "")}.${process.pid}`; // 공용 폴더에서 다른 PC와 겹치지 않게
    try {
      fs.writeFileSync(tmp, build());
      try { fs.renameSync(tmp, file); }
      catch (err) {
        try { fs.unlinkSync(tmp); } catch {}
        if (["EPERM", "EBUSY", "EACCES"].includes(err.code)) {
          if (!state.lockedSince) console.warn(`[XLSX] ${path.basename(file)} 파일이 열려 있어 새로 고치지 못했습니다. 엑셀을 닫으면 자동으로 새로 고칩니다.`);
          state.lockedSince ||= new Date().toISOString();
          retryAt = now + LOCKED_RETRY_MS;
          return;
        }
        throw err;
      }
      try { fs.writeFileSync(keyFile, key); } catch {}
      if (process.env.STATUS_XLSX_DEBUG) console.log("[XLSX] wrote", key);
      state.lastWritten = new Date().toISOString();
      state.lastError = ""; state.lockedSince = "";
    } catch (err) {
      try { fs.unlinkSync(tmp); } catch {}
      state.lastError = err.message;
      retryAt = now + LOCKED_RETRY_MS;
      console.warn("[XLSX] 현황 파일 저장 실패:", err.message);
    } finally { busy = false; }
  };
  const first = setTimeout(tick, 5000); first.unref?.();
  const timer = setInterval(tick, CHECK_MS); timer.unref?.();
  return () => { clearTimeout(first); clearInterval(timer); };
}
