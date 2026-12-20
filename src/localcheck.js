// 2단계 이상: 이 PC 자체 점검. 네트워크로 아무것도 받지 않고, 이 PC에서 버전 확인 명령만 실행
import cron from "node-cron";
import { execFile } from "node:child_process";
import { getSystems } from "./systems.js";
import { getSettings, updateSettings } from "./settings.js";
import { appHome } from "./paths.js";
import { processReport, heldBrief } from "./reports.js";

export function setupLocalCheck(app, ctx) {
  const localSystemId = () => getSettings().localSystemId || "";
  function runLocalCheck() {
    return new Promise((resolve, reject) => {
      const sid = localSystemId();
      const sys = getSystems().find(s => s.id === sid);
      if (!sys) return reject(new Error("'이 PC'로 지정한 시스템이 없습니다."));
      const win = process.platform === "win32";
      // 이름은 scriptQuote로 안전 처리됨(public/version-guide.js), 명령은 고정된 안내 표에서만 가져옴
      const { script } = globalThis.buildVersionScript(sys.name, sys.techs || [], win ? "ps" : "sh");
      const [cmd, args] = win
        ? ["powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8\n" + script]]
        : ["sh", ["-c", script]];
      execFile(cmd, args, { cwd: getSettings().localAppDir || appHome, timeout: 120000, windowsHide: true, maxBuffer: 1024 * 1024, encoding: "utf8" },
        (err, stdout) => {
          if (err && !stdout) return reject(new Error("버전 확인 명령을 실행하지 못했습니다: " + err.message));
          try { resolve(processReport(ctx, sid, stdout, "local")); } catch (e) { reject(e); }
        });
    });
  }
  app.put("/api/local-check", (req, res) => {
    const sid = String(req.body?.systemId || "");
    if (sid && !getSystems().some(s => s.id === sid)) return res.status(404).json({ error: "시스템을 찾을 수 없습니다." });
    updateSettings({ localSystemId: sid });
    res.json({ ok: true, systems: ctx.overview() });
  });
  app.post("/api/local-check/run", async (_req, res) => {
    try {
      const r = await runLocalCheck();
      res.json({ ok: true, applied: r.applied, held: heldBrief(r.held), failed: r.failed.map(f => f.name), systems: ctx.overview() });
    } catch (error) { res.status(400).json({ error: error.message }); }
  });
  console.log("[LOCAL] 이 PC 자체 점검 사용 (매일 09:05)");
  return cron.schedule(process.env.LOCAL_CHECK_CRON || "5 9 * * *", () => {
    if (localSystemId()) runLocalCheck().catch(err => console.warn("[LOCAL] 자체 점검 실패:", err.message));
  });
}
