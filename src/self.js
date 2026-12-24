// Security Watch 자신 점검: 이 프로그램에 든 Node.js·OpenSSL·SQLite 등에 해당하는 KISA 공지가 있는지 봄
// - 시스템 목록(systems.json)에는 넣지 않고, 실행 중인 버전을 그때그때 읽어 계산만 함
//   → 지우거나 고칠 수 없고, 공용 폴더에서 PC마다 exe 버전이 달라도 파일을 쓰거나 기록이 쌓이지 않음
// - 든 부품은 사용자가 따로 올릴 수 없으므로 할 일은 언제나 'Security Watch 새 버전 받기'
import fs from "node:fs";
import path from "node:path";
import { codeRoot } from "./paths.js";
import { APP_VERSION } from "./edition.js";
import { sharedMode } from "./shared.js";
import { listPosts, getDataRev, getSqliteVersion } from "./db.js";
import { techMatches } from "./matcher.js";
import { impactVerdict, compareVersions } from "./versions.js";
import { severityRank } from "./severity.js";

export const SELF_NAME = "Security Watch (이 프로그램)";
export const RELEASE_PAGE = "https://github.com/borayeon/security-watch/releases/latest";
const RELEASE_API = "https://api.github.com/repos/borayeon/security-watch/releases/latest";

// exe에는 node_modules가 없으므로 빌드할 때 버전을 박아 둠 (scripts/build-exe.mjs)
const DEPS = typeof __SW_DEPS__ !== "undefined" ? __SW_DEPS__ : null;
function depVersion(name) {
  if (DEPS) return DEPS[name] || "";
  try { return JSON.parse(fs.readFileSync(path.join(codeRoot, "node_modules", name, "package.json"), "utf8")).version; } catch { return ""; }
}
export function selfParts() {
  return [
    { name: "Node.js", aliases: ["nodejs", "node"], currentVersion: process.versions.node },
    { name: "OpenSSL", aliases: [], currentVersion: String(process.versions.openssl || "").replace(/\+.*$/, "") },
    { name: "SQLite", aliases: ["sqlite3", "sql.js"], currentVersion: getSqliteVersion() },
    { name: "Express", aliases: ["expressjs"], currentVersion: depVersion("express") },
    { name: "Nodemailer", aliases: [], currentVersion: depVersion("nodemailer") }
  ].filter(p => p.currentVersion);
}

export function checkParts(parts, posts) {
  return parts.map(t => {
    const notices = [], unsure = [];
    for (const p of posts) {
      if (!techMatches(`${p.title}\n${p.content}`, t)) continue;
      const v = impactVerdict(t, p);
      if (v.verdict === "safe") continue;
      (v.verdict === "vulnerable" ? notices : unsure).push({
        id: p.id, title: p.title, link: p.link, published_at: p.published_at, severity: p.severity || "", fixed: v.fixed
      });
    }
    return { name: t.name, version: t.currentVersion, notices, unsure };
  });
}

// 새 버전 확인: 해당하는 공지가 있을 때만, 결과는 메모리에만 둠 (공용 폴더에 쓰지 않음)
let latest = { at: 0, ok: false, version: "" }, asking = false;
export async function refreshLatest(fetchImpl = fetch, now = Date.now()) {
  if (String(process.env.UPDATE_CHECK).toLowerCase() === "false" || asking) return;
  if (now - latest.at < (latest.ok ? 6 : 1) * 3600000) return;
  asking = true;
  try {
    const res = await fetchImpl(RELEASE_API, { headers: { "User-Agent": "Security-Watch", Accept: "application/vnd.github+json" }, signal: AbortSignal.timeout(8000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const version = String((await res.json()).tag_name || "").replace(/^v/i, "");
    if (!/^\d+(\.\d+)+$/.test(version)) throw new Error("버전을 읽을 수 없음");
    latest = { at: now, ok: true, version };
  } catch (err) {
    console.warn("[SELF] 새 버전 확인 실패:", err.message);
    latest = { at: now, ok: false, version: "" };
  } finally { asking = false; }
}

// state: ok(해당 공지 없음) / update(새 버전 있음) / waiting(고친 새 버전이 아직 없음) / unknown(새 버전이 있는지 확인하지 못함)
export function selfState(affected, info, version = APP_VERSION) {
  if (!affected) return "ok";
  if (!info.ok) return "unknown";
  return compareVersions(info.version, version) > 0 ? "update" : "waiting";
}

let cache = { rev: null, parts: [] };
export function selfCheck() {
  const rev = getDataRev();
  if (cache.rev !== rev) cache = { rev, parts: checkParts(selfParts(), listPosts({ limit: 0 })) };
  const notices = [...new Map(cache.parts.flatMap(p => p.notices).map(n => [n.id, n])).values()];
  if (notices.length) refreshLatest();
  const severity = notices.map(n => n.severity).sort((a, b) => severityRank(b) - severityRank(a))[0] || "";
  return {
    name: SELF_NAME, version: APP_VERSION, shared: sharedMode, state: selfState(notices.length > 0, latest),
    latest: latest.version, link: RELEASE_PAGE, severity, count: notices.length, parts: cache.parts
  };
}

// 트레이 알림은 사용자가 할 수 있는 일(새 버전 받기)이 생겼을 때만, 새 버전마다 한 번
export function selfAlertRow(s = selfCheck()) {
  if (s.state !== "update") return null;
  return {
    id: `self:${s.latest}`, sev: { critical: "긴급", high: "높음", medium: "중간", low: "낮음" }[s.severity] || "",
    techs: "Security Watch", title: `이 프로그램에 해당하는 보안 공지가 ${s.count}건 있습니다`, systems: "", todo: `새 버전 v${s.latest} 받기`
  };
}
