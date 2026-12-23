// 프로그램 폴더(공용 폴더 모드면 공용 폴더)에 엑셀 현황 파일을 자동으로 저장해 두고, 데이터가 바뀌면 새로 고침
// - 가볍게: 5초마다 "바뀌었는지"만 보고, 바뀐 뒤 10초 동안 조용해지면 한 번만 만듦 (수집처럼 여러 번 바뀌는 동안은 기다림)
// - 여러 PC: 마지막으로 만든 데이터 번호를 data\status-xlsx.key에 적어 두어, 먼저 만든 PC가 있으면 다른 PC는 건너뜀
// - 누군가 엑셀로 열어 두면 바꿔 쓸 수 없으니, 그동안은 건너뛰고 2분 뒤 다시 시도
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { appHome } from "./paths.js";

const CHECK_MS = Number(process.env.STATUS_XLSX_CHECK_MS) || 5000;
const QUIET_MS = Number(process.env.STATUS_XLSX_QUIET_MS) || 10000;
const MAX_WAIT_MS = 30000; // 계속 바뀌어도(수집 중 등) 이만큼 지나면 한 번은 새로 만듦
const LOCKED_RETRY_MS = 120000;

export const statusFilePath = () => {
  const v = String(process.env.STATUS_XLSX ?? "").trim();
  if (/^(off|0|false|no)$/i.test(v)) return "";
  // on/true 등은 기본 파일 이름 (예전엔 "on"이라는 이름의 파일이 생겼음)
  return v && !/^(on|1|true|yes)$/i.test(v) ? path.resolve(appHome, v) : path.join(appHome, "Security-Watch-현황.xlsx");
};

const state = { file: "", lastWritten: "", lastError: "", lockedSince: "" };
export const statusFileInfo = () => ({ ...state, file: statusFilePath() });

// keyFn: 데이터가 같으면 같은 값 (공용 모드는 모든 PC가 같은 값을 보게 됨) · 아직 저장 전이면 ""
// build: 엑셀 파일 Buffer를 만듦
export function startStatusFile({ keyFn, build, keyDir }) {
  const file = statusFilePath();
  if (!file) return () => {};
  const keyFile = path.join(keyDir, "status-xlsx.key");
  let seenKey = "", seenAt = 0, dirtySince = 0, writtenKey = "", retryAt = 0, busy = false;
  const readKey = () => { try { return fs.readFileSync(keyFile, "utf8").trim(); } catch { return ""; } };
  const keyAge = () => { try { return fs.statSync(keyFile).mtimeMs; } catch { return 0; } };
  const ver = (k) => Number(/^v(\d+)\|/.exec(k || "")?.[1] || 0);
  // 엑셀이 열어 두면 쓰기로 열 수 없음 → 만들기 전에 가볍게 확인 (닫히면 다음 확인 때 바로 새로 고침)
  const isOpenElsewhere = () => {
    try { fs.closeSync(fs.openSync(file, "r+")); return false; }
    catch (err) { return ["EPERM", "EBUSY", "EACCES"].includes(err.code); }
  };
  const tmpPrefix = `${path.basename(file)}.tmp.${String(os.hostname() || "pc").replace(/[^\w-]/g, "")}.`;
  // 지난번에 꺼지면서 남은 내 임시 파일 정리
  try { for (const n of fs.readdirSync(path.dirname(file))) if (n.startsWith(tmpPrefix)) fs.unlinkSync(path.join(path.dirname(file), n)); } catch {}

  const tick = () => {
    if (busy) return;
    let key;
    try { key = keyFn(); } catch { return; }
    if (!key) return;
    const now = Date.now();
    if (key !== seenKey) { seenKey = key; seenAt = now; if (!dirtySince && key !== writtenKey) dirtySince = now; }
    const missing = !fs.existsSync(file);
    if (!missing && now - seenAt < QUIET_MS && now - (dirtySince || now) < MAX_WAIT_MS) return; // 아직 바뀌는 중
    if (now < retryAt) return;                          // 저장 실패 뒤 잠시 쉬는 중
    if (!missing) {
      const saved = readKey();
      if (saved === key) { writtenKey = key; dirtySince = 0; return; } // 나 또는 다른 PC가 이미 최신으로 만들어 둠
      // 더 새 버전 프로그램이 최근(10분 안)에 만든 파일은 덮어쓰지 않음 (PC마다 버전이 다를 때 번갈아 쓰지 않게)
      if (ver(saved) > ver(key) && now - keyAge() < 600000) return;
      if (isOpenElsewhere()) {                          // 누군가 엑셀로 열어 둠 → 닫힐 때까지 기다림
        if (!state.lockedSince) console.warn(`[XLSX] ${path.basename(file)} 파일이 열려 있어 새로 고치지 못했습니다. 엑셀을 닫으면 자동으로 새로 고칩니다.`);
        state.lockedSince ||= new Date().toISOString();
        return;
      }
    }
    busy = true;
    const tmp = path.join(path.dirname(file), tmpPrefix + process.pid); // 공용 폴더에서 다른 PC와 겹치지 않게
    try {
      fs.writeFileSync(tmp, build());
      try { fs.renameSync(tmp, file); }
      catch (err) {
        try { fs.unlinkSync(tmp); } catch {}
        if (["EPERM", "EBUSY", "EACCES"].includes(err.code)) {
          if (!state.lockedSince) console.warn(`[XLSX] ${path.basename(file)} 파일이 열려 있어 새로 고치지 못했습니다. 엑셀을 닫으면 자동으로 새로 고칩니다.`);
          state.lockedSince ||= new Date().toISOString();
          retryAt = now + 15000;
          return;
        }
        throw err;
      }
      try { fs.writeFileSync(keyFile, key); } catch {}
      writtenKey = key; dirtySince = 0;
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
