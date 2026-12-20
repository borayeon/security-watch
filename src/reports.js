// 2·3단계 공통: 점검 결과(SW|기술|원문)를 버전 대장에 반영. 의심스러운 변경은 보류
import { getSystems, applyReportedVersions } from "./systems.js";
import { parseAgentReport, splitSuspicious, setHeld, recordReport } from "./agents.js";
import { compareVersions, parseVersion } from "./versions.js";

export function processReport(ctx, sid, text, source, from = "") {
  const sys = getSystems().find(s => s.id === sid);
  if (!sys) throw new Error("시스템이 삭제되었습니다.");
  const rows = parseAgentReport(text, sys.techs || [], globalThis);
  const { apply, held } = splitSuspicious(rows, compareVersions, parseVersion);
  const applied = applyReportedVersions(sid, apply.map(r => ({ techId: r.techId, to: r.to })), source);
  setHeld(sid, held);
  const failed = rows.filter(r => !r.to).map(r => ({ name: r.name, raw: r.raw }));
  const reported = new Set(rows.map(r => r.techId));
  const missing = (sys.techs || []).filter(t => !reported.has(t.id)).map(t => t.name);
  recordReport(sid, { source, from, techs: rows.length, applied, held: held.map(h => ({ name: h.name, from: h.from, to: h.to, reason: h.reason })), failed, missing });
  if (applied.length) ctx.afterVersionChange();
  console.log(`[${source === "local" ? "LOCAL" : "AGENT"}] ${sys.name}: 보고 ${rows.length}건, 변경 ${applied.length}건, 보류 ${held.length}건${from ? ` (${from})` : ""}`);
  return { sys, rows, applied, held, failed };
}
export const heldBrief = (held) => held.map(h => ({ name: h.name, from: h.from, to: h.to, reason: h.reason }));
