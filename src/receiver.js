// 3단계 전용: 다른 서버의 버전 보고 받기. 1·2단계 실행 파일에는 이 파일이 아예 들어가지 않음
// 대시보드와 다른 포트에서 POST /api/agent/report 하나만 받음 (허용 IP, 요청 제한, 토큰 해시, 첫 IP 고정, 의심 변경 보류)
import express from "express";
import { getSystems } from "./systems.js";
import { issueToken, systemIdByToken, checkSource, revokeAgent } from "./agentTokens.js";
import { EDITION, features, AGENT_PORT, AGENT_HOST, parseAllowList, ipAllowed, normalizeIp } from "./edition.js";
import { processReport } from "./reports.js";

export function setupReceiver(app, ctx) {
  ctx.receiverInfo = () => ({ edition: EDITION, compiled: true, enabled: features.receiver, port: AGENT_PORT, allowIps: parseAllowList() });

  app.post("/api/agents/:sid/token", (req, res) => {
    if (!features.receiver) return res.status(403).json({ error: "다른 서버의 보고 받기가 꺼져 있습니다. .env에 AGENT_RECEIVER=on을 넣고 다시 실행하세요." });
    if (!getSystems().some(s => s.id === req.params.sid)) return res.status(404).json({ error: "먼저 시스템을 저장해 주세요." });
    res.json({ token: issueToken(req.params.sid) });
  });
  app.delete("/api/agents/:sid", (req, res) => { revokeAgent(req.params.sid); res.json({ ok: true, systems: ctx.overview() }); });

  if (!features.receiver) {
    console.log("[AGENT] AGENT_RECEIVER=on이 아니어서 다른 서버의 보고는 받지 않습니다.");
    return null;
  }
  const rx = express();
  rx.disable("x-powered-by");
  const hits = new Map(); // ip → { start, count, fails }
  const WINDOW = 10 * 60 * 1000, MAX_REQ = 30, MAX_FAIL = 5;
  rx.post("/api/agent/report", (req, res, next) => {
    const ip = normalizeIp(req.socket.remoteAddress);
    if (!ipAllowed(ip)) { console.warn(`[AGENT] 허용 IP가 아님: ${ip}`); return res.status(403).json({ error: "허용되지 않은 IP입니다." }); }
    const now = Date.now();
    let h = hits.get(ip);
    if (!h || now - h.start > WINDOW) { h = { start: now, count: 0, fails: 0 }; hits.set(ip, h); }
    if (hits.size > 2000) for (const [k, v] of hits) if (now - v.start > WINDOW) hits.delete(k); // 오래된 기록 정리
    h.count++;
    if (h.count > MAX_REQ || h.fails >= MAX_FAIL) return res.status(429).json({ error: "요청이 너무 많습니다. 잠시 후 다시 시도하세요." });
    req.swIp = ip; req.swHit = h;
    next();
  }, express.text({ type: () => true, limit: "64kb" }), (req, res) => {
    const sid = systemIdByToken(req.headers["x-sw-token"]);
    if (!sid) { req.swHit.fails++; return res.status(401).json({ error: "토큰이 올바르지 않습니다. Security Watch에서 설치 스크립트를 다시 받아 주세요." }); }
    const src = checkSource(sid, req.swIp);
    if (!src.ok) { req.swHit.fails++; console.warn(`[AGENT] ${sid}: 고정 IP(${src.pinnedIp})가 아닌 ${req.swIp}에서 보고 → 거부`); return res.status(403).json({ error: "이 토큰은 다른 서버에 고정되어 있습니다. Security Watch에서 새 설치 스크립트를 만드세요." }); }
    try {
      const r = processReport(ctx, sid, typeof req.body === "string" ? req.body : "", "agent", req.swIp);
      res.json({ ok: true, system: r.sys.name, reported: r.rows.length, changed: r.applied.map(a => `${a.name} ${a.from || "-"} -> ${a.to}`),
        held: r.held.map(h => `${h.name} ${h.from} -> ${h.to} (${h.reason})`), failed: r.failed.map(f => f.name) });
    } catch (error) { res.status(400).json({ error: error.message }); }
  });
  rx.use((_req, res) => res.status(404).end());
  const srv = rx.listen(AGENT_PORT, AGENT_HOST, () => console.log(`[AGENT] 다른 서버의 보고 받기: http://${AGENT_HOST}:${AGENT_PORT}/api/agent/report (허용 IP: ${parseAllowList().join(", ") || "제한 없음"})`));
  srv.on("error", (err) => console.error(`[AGENT] 보고 수신 포트 ${AGENT_PORT} 열기 실패:`, err.message));
  return srv;
}
