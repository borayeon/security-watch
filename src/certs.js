// 추가 기능: SSL 인증서 만료일 (켠 PC에서만 화면·알림이 보임)
// 인증서 목록과 마지막 확인 결과는 함께 쓰는 설정(certs)에, 켜고 끄기는 PC별 설정(certWatch)에 저장
import tls from "node:tls";
import net from "node:net";
import crypto from "node:crypto";
import { domainToASCII } from "node:url";
import cron from "node-cron";
import { getSettings, updateSettings } from "./settings.js";

export const ALERT_DAYS = [30, 7, 1]; // 만료 30일·7일·1일 전, 그리고 만료된 날에 트레이 알림
const MAX_CERTS = 200;
const DAY = 86400000;

export const certWatchOn = () => getSettings().certWatch === true;
// 백업 파일 등으로 형식이 깨진 항목이 들어와도 화면이 멈추지 않게 거름
const listOf = (settings) => (Array.isArray(settings.certs) ? settings.certs : []).filter(c => c && typeof c.host === "string" && Number.isInteger(c.port));
const list = () => listOf(getSettings());
// 읽고 고쳐 쓰기는 잠금 안에서 최신 목록으로 (다른 PC가 막 추가한 항목을 지우지 않게)
const editList = (fn) => updateSettings(cur => ({ certs: fn(listOf(cur)) }));

// "https://www.example.com:8443/path" → { host: "www.example.com", port: 8443 }
export function parseAddress(input) {
  let s = String(input || "").trim();
  if (!s) throw new Error("주소를 입력해 주세요.");
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/[/?#].*$/, "").replace(/^[^@]*@/, "");
  let host = s, port = 443;
  const v6 = s.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (v6) { host = v6[1]; if (v6[2]) port = Number(v6[2]); }
  else if ((s.match(/:/g) || []).length === 1) { const i = s.lastIndexOf(":"); host = s.slice(0, i); port = Number(s.slice(i + 1)); }
  host = host.toLowerCase();
  const typed = host;
  if (/[^\x00-\x7f]/.test(host)) host = domainToASCII(host); // 한글 주소 → xn--…
  if (!host || host.length > 253 || host.split(".").some(x => x.length > 63) || !(net.isIP(host) || /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(host))) throw new Error("주소 형식이 올바르지 않습니다. 예: www.example.com 또는 10.0.0.5:8443");
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("포트 번호가 올바르지 않습니다.");
  return typed === host ? { host, port } : { host, port, typed };
}

const daysLeft = (validTo, now = Date.now()) => Math.floor((Date.parse(validTo) - now) / DAY);
const name = (o) => (o && (o.CN || o.O)) ? String(Array.isArray(o.CN) ? o.CN[0] : (o.CN || o.O)) : "";

// 인증서만 읽고 바로 끊음 (데이터는 보내지 않음). 사내 CA·자체 서명 인증서도 만료일은 읽음
export function fetchCert(host, port, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, timeout: timeoutMs }, () => {
      const c = sock.getPeerCertificate();
      const out = c && c.valid_to ? {
        validFrom: new Date(c.valid_from).toISOString(), validTo: new Date(c.valid_to).toISOString(),
        subject: name(c.subject), issuer: name(c.issuer), trusted: sock.authorized === true,
        trustNote: sock.authorized ? "" : String(sock.authorizationError || "")
      } : null;
      sock.end();
      out ? resolve(out) : reject(new Error("인증서를 받지 못했습니다."));
    });
    sock.on("timeout", () => { sock.destroy(); reject(new Error("응답이 없습니다 (10초).")); });
    sock.on("error", (e) => reject(new Error(e.code === "ENOTFOUND" ? "주소를 찾을 수 없습니다." : e.code === "ECONNREFUSED" ? "연결이 거부되었습니다." : e.code === "ECONNRESET" ? "연결이 끊겼습니다 (ECONNRESET)." : e.message)));
  });
}

const TRUST_KO = { DEPTH_ZERO_SELF_SIGNED_CERT: "자체 서명", SELF_SIGNED_CERT_IN_CHAIN: "자체 서명(체인)", UNABLE_TO_GET_ISSUER_CERT_LOCALLY: "사내 CA 또는 신뢰하지 않는 발급자", UNABLE_TO_VERIFY_LEAF_SIGNATURE: "발급자 확인 불가", CERT_HAS_EXPIRED: "만료됨", ERR_TLS_CERT_ALTNAME_INVALID: "주소와 인증서 이름이 다름" };
function view(c, now = Date.now()) {
  const r = c.result || {};
  const left = r.validTo ? daysLeft(r.validTo, now) : null;
  return { id: c.id, name: c.name || "", host: c.host, port: c.port, addedBy: c.addedBy || "",
    validTo: r.validTo || "", validFrom: r.validFrom || "", subject: r.subject || "", issuer: r.issuer || "",
    trusted: r.trusted !== false, trustNote: r.trustNote ? (TRUST_KO[r.trustNote] || r.trustNote) : "",
    error: r.error || "", checkedAt: r.checkedAt || "", daysLeft: left,
    level: left == null ? "unknown" : left < 0 ? "expired" : left <= 7 ? "danger" : left <= 30 ? "warn" : "ok" };
}
export const certList = () => list().map(c => view(c)).sort((a, b) => (a.daysLeft ?? 1e9) - (b.daysLeft ?? 1e9) || a.host.localeCompare(b.host));
export const certInfo = () => ({ enabled: certWatchOn(), alertDays: ALERT_DAYS, items: certWatchOn() ? certList() : [] });

// 결과는 최신 목록에 id로 합침 (확인하는 동안 다른 PC가 추가·삭제했을 수 있음)
function saveResults(results) {
  editList(cur => cur.map(c => results.has(c.id) ? { ...c, result: results.get(c.id) } : c));
}
// 확인은 한 번에 하나씩 차례로 (확인하는 동안 추가한 주소도 빠지지 않게 뒤에 이어서)
let queue = Promise.resolve();
export function checkAll(ids) {
  const run = queue.then(() => runCheck(ids));
  queue = run.catch(() => {});
  return run;
}
async function runCheck(ids) {
  {
    const targets = list().filter(c => !ids || ids.includes(c.id));
    const results = new Map();
    for (let i = 0; i < targets.length; i += 5) { // 한 번에 5개씩
      await Promise.all(targets.slice(i, i + 5).map(async (c) => {
        const checkedAt = new Date().toISOString();
        try { results.set(c.id, { ...(await fetchCert(c.host, c.port).catch(e => /ECONNRESET|socket hang up/.test(e.message) ? fetchCert(c.host, c.port) : Promise.reject(e))), checkedAt }); } // 연결이 끊기면 한 번 더
        catch (e) { results.set(c.id, { ...(c.result || {}), error: e.message, checkedAt }); } // 실패해도 지난 만료일은 남김
      }));
    }
    if (results.size) saveResults(results);
    const failed = [...results.values()].filter(r => r.error).length;
    if (targets.length) console.log(`[CERT] 인증서 ${targets.length}개 확인 (실패 ${failed})`);
    return certList();
  }
}

export function addCert(address, label, by = "") {
  const { host, port, typed } = parseAddress(address);
  const item = { id: "c-" + crypto.randomBytes(5).toString("hex"), name: String(label || "").trim().slice(0, 80) || (typed || "").slice(0, 80), host, port, addedBy: by, addedAt: new Date().toISOString() };
  editList(cur => {
    if (cur.some(c => c.host === host && c.port === port)) throw new Error("이미 등록된 주소입니다.");
    if (cur.length >= MAX_CERTS) throw new Error(`인증서는 ${MAX_CERTS}개까지 등록할 수 있습니다.`);
    return [...cur, item];
  });
  return item;
}
export function updateCert(id, label) {
  editList(cur => {
    if (!cur.some(c => c.id === id)) throw new Error("인증서를 찾을 수 없습니다.");
    return cur.map(c => c.id === id ? { ...c, name: String(label || "").trim().slice(0, 80) } : c);
  });
}
export function removeCert(id) { editList(cur => cur.filter(c => c.id !== id)); }
export function setCertWatch(on) { updateSettings({ certWatch: on === true }); }

// 트레이 알림 줄: 단계(30·7·1일 전, 만료)마다 한 번씩. id에 만료일이 들어가 갱신하면 새로 셈
const localDay = (v) => { const d = new Date(v), p = (n) => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`; };
export function certAlertRows(now = Date.now()) {
  if (!certWatchOn()) return [];
  const rows = [];
  for (const c of certList()) {
    if (c.daysLeft == null) continue;
    const d = c.daysLeft;
    const stage = d < 0 ? "expired" : ALERT_DAYS.slice().reverse().find(x => d <= x);
    if (stage == null) continue;
    const label = c.name || c.host;
    const addr = c.port === 443 ? c.host : `${c.host}:${c.port}`;
    const when = c.validTo.slice(0, 10), day = localDay(c.validTo); // when은 알림 id용(형식 유지), 글에는 이 PC 날짜
    rows.push({
      id: `cert:${c.id}:${when}:${stage}`,
      sev: d < 0 || d <= 7 ? "높음" : "중간",
      techs: "SSL 인증서",
      title: d < 0 ? `${label} 인증서가 만료되었습니다 (${day})` : d === 0 ? `${label} 인증서가 ${day === localDay(now) ? "오늘" : "내일"} 만료됩니다` : `${label} 인증서 만료 ${d}일 전 (${day})`,
      systems: addr,
      todo: "인증서 갱신 후 '지금 확인'"
    });
  }
  return rows;
}

// 켠 PC만 매일 확인. 켠 직후·실행 직후에도 오래된 결과면 한 번 확인
export function setupCerts() {
  const stale = () => list().some(c => !c.result?.checkedAt || Date.now() - Date.parse(c.result.checkedAt) > 20 * 3600000);
  setTimeout(() => { if (certWatchOn() && stale()) checkAll().catch(() => {}); }, 15000).unref();
  return cron.schedule(process.env.CERT_CHECK_CRON || "10 9 * * *", () => {
    if (certWatchOn()) checkAll().catch(err => console.warn("[CERT] 확인 실패:", err.message));
  });
}
