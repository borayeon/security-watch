const $ = (id) => document.getElementById(id);
const $$ = (sel) => [...document.querySelectorAll(sel)];
const esc = (v = "") => String(v).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const safeUrl = (u) => /^https?:\/\//i.test(u || "") ? u : "";
const fmtDate = (v) => { if (!v) return ""; const d = /^\d{4}-\d{2}-\d{2}$/.test(v) ? new Date(v + "T00:00:00") : new Date(v); return isNaN(d) ? v : d.toLocaleDateString("ko-KR"); };
const todayStr = () => { const d = new Date(), p = n => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`; };
const toDateVal = (v) => { if (!v) return ""; if (/^\d{4}-\d{2}-\d{2}$/.test(v)) return v; const d = new Date(v); if (isNaN(d)) return ""; const p = n => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`; };
const enc = encodeURIComponent;
const STATUSES = ["미확인", "확인 중", "조치 필요", "조치 완료", "영향 없음"];

/* 심각도: 긴급(CVSS 9.0+) / 높음(7.0+) / 중간(4.0+) / 낮음 */
const SEV = { critical: "긴급", high: "높음", medium: "중간", low: "낮음" };
const SEV_SOURCE = { nvd: "NVD CVSS", kisa: "KISA 본문 CVSS", keyword: "키워드 추정" };
const sevOf = (p) => ({
  key: p.severity || "",
  score: p.severityScore ?? p.severity_score ?? null,
  source: p.severitySource || p.severity_source || "",
  detail: p.severityDetail || p.severity_detail || ""
});
function sevText(p) {
  const v = sevOf(p);
  if (!SEV[v.key]) return "미분류";
  return `${SEV[v.key]}${v.score ? ` (CVSS ${v.score})` : ""}${v.source === "keyword" ? " - 추정" : ""}`;
}
function sevBadge(p) {
  const v = sevOf(p);
  if (!SEV[v.key]) return `<span class="badge sev sev-none" data-tip="CVE 점수나 취약점 유형 정보가 없어 심각도를 분류하지 못했습니다.">미분류</span>`;
  const est = v.source === "keyword";
  const tip = `심각도 ${SEV[v.key]} · 근거: ${v.detail || SEV_SOURCE[v.source] || "-"}${est ? " (CVSS 점수가 없어 취약점 유형으로 추정)" : ""}`;
  return `<span class="badge sev sev-${v.key}${est ? " est" : ""}" data-tip="${esc(tip)}">${SEV[v.key]}${v.score ? ` ${esc(v.score)}` : ""}${est ? "?" : ""}</span>`;
}
const parseVer = (s) => { const m = String(s ?? "").match(/\d+(?:\.\d+)*/); return m ? m[0].split(".").map(Number) : null; };
const cmpVer = (a, b) => {
  const x = parseVer(a), y = parseVer(b);
  if (!x || !y) return null;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
};
const manualTarget = (t) => { const v = String(t.targetVersion || "").trim(); return v && v !== String(t.currentVersion || "").trim() ? v : ""; };
// 업데이트할 버전: 직접 지정한 값 > KISA 공지 해결 버전으로 자동 계산한 값 (현재 버전보다 높을 때만)
const effTarget = (t) => {
  const m = manualTarget(t);
  if (m) return m;
  const auto = String(t.autoTarget || "").trim();
  const cur = String(t.currentVersion || "").trim();
  if (!auto || auto === cur) return "";
  if (cur) {
    const c = cmpVer(auto, cur);
    if (c !== null && c <= 0) return "";
  }
  return auto;
};
const needs = (t) => !!effTarget(t);
const SEV_ORDER = ["critical", "high", "medium", "low", ""];
const sevRank = (k) => { const i = SEV_ORDER.indexOf(k || ""); return i < 0 ? SEV_ORDER.length : i; };
const linkOf = (t) => t.advisoryLink || t.posts?.[0]?.link || "";
const advOpen = new Set();   // 시스템 탭에서 '설정'을 펼친 기술
const actOpen = new Set();   // 이슈 탭에서 공지 목록을 펼친 항목

let data = [];      // 서버 상태 (이슈 포함)
let edit = [];      // 시스템 탭 편집본
let dirty = false;
let lastDataJson = "";
let uidSeq = 0;
let issueFilter = "all"; // "all" | "due" | "update" | "check" | "nover" | "patched" | "sev:<등급>"
let fastPollTimer = null;
const open = new Set();

const SEEN = "sw-seen-posts";
const NEW_IDS = "sw-new-ids";
const loadJson = (k, fb) => { try { const v = JSON.parse(localStorage.getItem(k)); return v ?? fb; } catch { return fb; } };
const getNewIds = () => new Set(loadJson(NEW_IDS, []));
function setNewIds(set) { localStorage.setItem(NEW_IDS, JSON.stringify([...set])); }
function clearNewId(id) { const s = getNewIds(); if (s.delete(id)) setNewIds(s); }

async function api(url, options = {}) {
  const r = await fetch(url, { headers: { "Content-Type": "application/json" }, ...options });
  // 화면 파일만 새 버전이고 서버는 다시 시작하기 전이면 새 기능 주소가 없음 (JSON 대신 오류 페이지)
  if (r.status === 404 && !String(r.headers.get("content-type") || "").includes("json")) {
    throw new Error("서버가 아직 예전 버전입니다. 트레이 아이콘 우클릭 → '서버 재시작' 후 다시 시도해 주세요.");
  }
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || r.statusText);
  const rev = r.headers.get("X-Systems-Rev");
  if (rev) lastSysRev = rev;
  return d;
}
// 공용 폴더 모드: 화면이 고치기 시작한 시스템 목록의 판 (저장할 때 서버가 다른 사람 변경과 합침)
let lastSysRev = "", editBaseRev = "";

/* ───────── 탭 ───────── */
function showTab(name) {
  if (!["issues", "systems", "posts", "ledger"].includes(name)) name = "issues";
  $$(".tab").forEach(s => s.hidden = s.id !== `tab-${name}`);
  $$("[data-tab]").forEach(b => b.classList.toggle("active", b.dataset.tab === name));
  history.replaceState(null, "", `#${name}`);
}
$$("[data-tab]").forEach(b => b.addEventListener("click", () => showTab(b.dataset.tab)));
window.addEventListener("hashchange", () => showTab(location.hash.slice(1)));

/* ───────── 찾기 · 바로가기 (Ctrl+K) ───────── */
// 어디서든 Ctrl+K 또는 / : 시스템·기술·공지·기능을 이름 일부로 찾아 바로 이동
let palItems = [], palSel = 0, palPosts = null;
const norm = (v) => String(v || "").toLowerCase().replace(/\s+/g, "");
function palSource() {
  const items = [
    { kind: "이동", label: "이슈 현황", run: () => showTab("issues") },
    { kind: "이동", label: "보안공지", run: () => showTab("posts") },
    { kind: "이동", label: "버전 대장", run: () => showTab("ledger") },
    { kind: "이동", label: "시스템 관리", run: () => showTab("systems") },
    { kind: "기능", label: "지금 수집", hint: "KISA 공지 바로 가져오기", run: () => $("collect").click() },
    { kind: "기능", label: "메일 설정", run: () => $("openMail").click() },
    { kind: "기능", label: "패치노트", run: () => $("openChangelog").click() },
    { kind: "기능", label: "보안 주의사항", run: () => openSecurity() },
    { kind: "기능", label: "시스템 추가", run: () => { showTab("systems"); $("addSys").click(); } },
    { kind: "기능", label: "엑셀 현황 파일 저장 (전체)", run: () => $("expXlsx").click() },
    { kind: "기능", label: "버전 대장 CSV 내보내기", run: () => $("ledgerCsv").click() },
    { kind: "기능", label: "백업 파일 받기", hint: "시스템·처리 기록·공지 상태", run: () => $("backupExport").click() },
    { kind: "기능", label: "백업 파일 가져오기", run: () => $("backupImport").click() }
  ];
  for (const sys of data || []) {
    items.push({ kind: "시스템", label: sys.name, hint: `기술 ${sys.techs.length}개${sys.issueCount ? ` · 이슈 ${sys.issueCount}` : ""}`, run: () => openSystem(sys.id) });
    for (const t of sys.techs) items.push({ kind: "기술", label: `${t.name} ${t.currentVersion || ""}`.trim(), hint: sys.name + (t.issue ? ` · ${actionOf(t).label || "조치 필요"}` : ""), bad: !!t.issue, run: () => openSystem(sys.id) });
  }
  for (const p of palPosts || []) items.push({ kind: "공지", label: p.title, hint: `${fmtDate(p.published_at)} · ${p.status}${(p.cves || []).length ? " · " + p.cves.slice(0, 2).join(", ") : ""}`, key: (p.cves || []).join(" "),
    run: () => { $("search").value = p.title; $("relevance").value = "all"; $("status").value = "all"; showTab("posts"); loadPosts(); } });
  return items;
}
function openSystem(id) {
  open.add(id); renderSystems(); showTab("systems");
  setTimeout(() => document.querySelector(`[data-toggle="${CSS.escape(id)}"]`)?.scrollIntoView({ behavior: "smooth", block: "start" }), 50);
}
function renderPalette() {
  const q = norm($("palQ").value);
  const all = palSource();
  palItems = (q ? all.filter(x => norm(x.label + x.hint + (x.key || "") + x.kind).includes(q)) : all.filter(x => x.kind !== "공지" && x.kind !== "기술")).slice(0, 40);
  palSel = Math.min(palSel, Math.max(0, palItems.length - 1));
  $("palList").innerHTML = palItems.length ? palItems.map((x, i) => `<li role="option" class="${i === palSel ? "on" : ""}" data-pal="${i}" aria-selected="${i === palSel}">
      <span class="pal-kind k-${esc(x.kind)}">${esc(x.kind)}</span><span class="pal-label ${x.bad ? "bad" : ""}">${esc(x.label)}</span><span class="pal-hint">${esc(x.hint || "")}</span></li>`).join("")
    : `<li class="pal-empty">찾는 항목이 없습니다.</li>`;
  $("palList").querySelector("li.on")?.scrollIntoView({ block: "nearest" });
}
async function openPalette() {
  if ($("palette").open) return;
  $("palQ").value = ""; palSel = 0;
  $("palette").showModal(); renderPalette(); $("palQ").focus();
  if (!palPosts) { try { palPosts = await api("/api/posts?relevance=all&status=all&severity=all&fields=brief"); renderPalette(); } catch {} }
}
function runPal(i) { const x = palItems[i]; if (!x) return; $("palette").close(); x.run(); }
$("openPalette").addEventListener("click", openPalette);
$("palQ").addEventListener("input", () => { palSel = 0; renderPalette(); });
$("palQ").addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown") { e.preventDefault(); palSel = Math.min(palSel + 1, palItems.length - 1); renderPalette(); }
  else if (e.key === "ArrowUp") { e.preventDefault(); palSel = Math.max(palSel - 1, 0); renderPalette(); }
  else if (e.key === "Enter") { e.preventDefault(); runPal(palSel); }
});
$("palList").addEventListener("click", (e) => { const li = e.target.closest("[data-pal]"); if (li) runPal(Number(li.dataset.pal)); });
$("palette").addEventListener("click", (e) => { if (e.target === $("palette")) $("palette").close(); });
document.addEventListener("keydown", (e) => {
  const typing = e.target.closest?.("input, select, textarea, [contenteditable]");
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); }
  else if (e.key === "/" && !typing && !document.querySelector("dialog[open]")) { e.preventDefault(); openPalette(); }
});

/* ───────── 매일 자동 보고 (에이전트) ───────── */
const AGENT_STALE_H = 36; // 매일 보고인데 36시간 넘게 소식이 없으면 끊김
function agentAge(at) { return at ? (Date.now() - new Date(at).getTime()) / 3600000 : Infinity; }
function agentOf(sid) { return (data || []).find(s => s.id === sid)?.agent || null; }
function agentBadge(sid) {
  const a = agentOf(sid);
  if (!a?.enabled) return "";
  if (!a.lastReportAt) return `<span class="badge agent-wait" data-tip="설치 스크립트를 서버에서 실행하면 첫 보고가 들어옵니다.">자동 보고 대기</span>`;
  const h = agentAge(a.lastReportAt);
  const when = h < 1 ? "방금" : h < 48 ? `${Math.floor(h)}시간 전` : `${Math.floor(h / 24)}일 전`;
  return h > AGENT_STALE_H
    ? `<span class="badge agent-stale" data-tip="마지막 자동 보고: ${esc(fmtDateTime(a.lastReportAt))}. 서버의 예약 작업이 멈췄거나 이 PC에 접속하지 못하고 있습니다.">자동 보고 끊김 · ${when}</span>`
    : `<span class="badge agent-ok" data-tip="마지막 자동 보고: ${esc(fmtDateTime(a.lastReportAt))}">자동 보고 · ${when}</span>`;
}
let agentSid = "", agentKind = localStorage.getItem("sw.agentKind") || "ps", agentInfo = null, agentToken = "";
async function openAgent(si) {
  const s = edit[si];
  if (!s || !(data || []).some(x => x.id === s.id)) return alert("시스템이 아직 저장되지 않았습니다. 잠시 후 다시 눌러 주세요.");
  if (agentSid !== s.id) agentToken = ""; // 토큰 원문은 발급 직후 이 창에서만 보임
  agentSid = s.id;
  $("agentSysName").textContent = s.name;
  await loadAgentInfo();
  const saved = localStorage.getItem("sw.agentUrl");
  $("agentUrl").value = saved || `http://${location.hostname}:${agentInfo.receiver.port}`;
  renderAgent();
  $("agentModal").showModal();
}
async function loadAgentInfo() { agentInfo = await api(`/api/agents/${enc(agentSid)}`); renderAgent(); }
function heldHtml(sid, held) {
  if (!held?.length) return "";
  return `<div class="held-box"><b>확인이 필요한 버전 변경 ${held.length}건</b> <span class="muted">(자동으로 반영하지 않고 보류했습니다)</span>
    ${held.map(h => `<div class="held-row"><span><b>${esc(h.name)}</b> <span class="vflow">${esc(h.from || "-")} <i>→</i> <b>${esc(h.to)}</b></span> <span class="muted">${esc(h.reason)}</span></span>
      <span><button class="done small" data-held="${esc(sid)}|${esc(h.techId)}|1">적용</button> <button class="ghost small" data-held="${esc(sid)}|${esc(h.techId)}|0">무시</button></span></div>`).join("")}</div>`;
}
function renderAgent() {
  const s = (data || []).find(x => x.id === agentSid);
  if (!s || !agentInfo || !$("agentModal")) return;
  const rx = agentInfo.receiver || {};
  document.querySelectorAll("[data-agent-kind]").forEach(b => b.classList.toggle("on", b.dataset.agentKind === agentKind));
  const warn = [];
  if (!rx.enabled) warn.push(`다른 서버의 보고 받기가 꺼져 있습니다. 켜려면 <code>.env</code>에 <code>EDITION=3</code>과 <code>AGENT_RECEIVER=on</code>을 넣고 다시 실행하세요.`);
  else {
    warn.push(`보고는 대시보드와 다른 <b>${esc(rx.port)}번 포트</b>로만 받습니다. 대시보드는 계속 이 PC 안에서만 열립니다. 방화벽에서 ${esc(rx.port)}번 포트를 보고할 서버에만 열어 주세요.`);
    warn.push(rx.allowIps?.length ? `허용 IP: ${esc(rx.allowIps.join(", "))}` : `허용 IP 목록이 비어 있습니다. <code>.env</code>의 <code>AGENT_ALLOW_IPS</code>에 보고할 서버 IP(예: 192.168.0.0/24)를 넣는 것을 권장합니다.`);
    warn.push("보고는 HTTP 평문입니다. 사내망 안에서만 쓰세요.");
  }
  $("agentHostWarn").hidden = !warn.length;
  $("agentHostWarn").innerHTML = warn.map(w => `<div>⚠ ${w}</div>`).join("");
  const base = $("agentUrl").value.trim().replace(/\/+$/, "");
  $("agentScript").value = agentToken
    ? window.buildAgentInstaller(s.name, s.techs, agentKind, `${base}/api/agent/report`, agentToken)
    : agentInfo.enabled
      ? "# 보안을 위해 토큰 원문은 저장하지 않습니다.\n# 설치 스크립트가 다시 필요하면 아래 '새 설치 스크립트 만들기'를 누르세요. (이전 스크립트는 더 이상 보고할 수 없게 됩니다)"
      : "# 아래 '설치 스크립트 만들기'를 누르면 이 시스템 전용 토큰이 담긴 설치 스크립트가 만들어집니다.";
  $("agentCopy").disabled = !agentToken;
  $("agentReissue").textContent = agentInfo.enabled ? "새 설치 스크립트 만들기" : "설치 스크립트 만들기";
  $("agentReissue").disabled = !rx.enabled;
  $("agentRevoke").hidden = !agentInfo.enabled;
  const r = agentInfo.lastReport;
  $("agentStatus").innerHTML = (agentInfo.pinnedIp ? `<p class="muted">보고 서버 고정: <b>${esc(agentInfo.pinnedIp)}</b> (다른 IP에서 같은 토큰으로 오면 거부)</p>` : "")
    + (agentInfo.rejected ? `<p class="warn-text">⚠ ${esc(fmtDateTime(agentInfo.rejected.at))} ${esc(agentInfo.rejected.ip)}: ${esc(agentInfo.rejected.reason)} → 거부함</p>` : "")
    + heldHtml(agentSid, agentInfo.held)
    + (!agentInfo.lastReportAt
      ? (agentInfo.enabled ? `<p class="muted">아직 보고가 없습니다. 설치 스크립트를 이 서버에서 실행하면 바로 첫 보고가 들어옵니다.</p>` : "")
      : `<p><b>마지막 보고</b> ${esc(fmtDateTime(agentInfo.lastReportAt))}${r?.from ? ` <span class="muted">(${esc(r.from)})</span>` : ""} · 기술 ${r?.techs ?? 0}개 확인</p>
       ${r?.applied?.length ? `<p>바뀐 버전: ${r.applied.map(a => `<span class="vflow">${esc(a.name)} ${esc(a.from || "-")} <i>→</i> <b>${esc(a.to)}</b></span>`).join(" ")}</p>` : `<p class="muted">바뀐 버전 없음</p>`}
       ${r?.failed?.length ? `<p class="muted">버전을 찾지 못함(명령 실패): ${esc(r.failed.map(f => f.name).join(", "))}</p>` : ""}
       ${r?.missing?.length ? `<p class="muted">자동 점검 명령이 없는 기술(직접 입력): ${esc(r.missing.join(", "))}</p>` : ""}`);
}
async function resolveHeld(sid, techId, apply) {
  const r = await api(`/api/agents/${enc(sid)}/held`, { method: "POST", body: JSON.stringify({ techIds: [techId], apply }) });
  applyServerSystems(r.systems, { forceRender: true });
  if ($("agentModal").open) await loadAgentInfo();
  note(apply ? "보류된 버전을 적용했습니다." : "보류된 변경을 무시했습니다.");
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-agent]");
  if (b) { openAgent(Number(b.dataset.agent)).catch(err => alert("자동 보고 설정을 열지 못했습니다: " + err.message)); return; }
  const k = e.target.closest("[data-agent-kind]");
  if (k) { agentKind = k.dataset.agentKind; localStorage.setItem("sw.agentKind", agentKind); renderAgent(); return; }
  const h = e.target.closest("[data-held]");
  if (h) { const [sid, tid, ap] = h.dataset.held.split("|"); resolveHeld(sid, tid, ap === "1").catch(err => alert(err.message)); }
});
$("agentUrl").addEventListener("input", () => { localStorage.setItem("sw.agentUrl", $("agentUrl").value.trim()); renderAgent(); });
$("agentCopy").addEventListener("click", () => copy($("agentScript").value, "설치 스크립트를 복사했습니다. 이 서버에서 관리자 권한으로 실행해 주세요."));
$("agentClose").addEventListener("click", () => { agentToken = ""; $("agentModal").close(); });
$("agentRefresh").addEventListener("click", () => loadAgentInfo().then(() => loadSystems()).catch(err => alert(err.message)));
$("agentReissue").addEventListener("click", async () => {
  if (agentInfo.enabled && !confirm("새 토큰을 발급하면 이미 설치한 스크립트는 더 이상 보고할 수 없고, 고정된 IP도 해제됩니다. 계속할까요?")) return;
  try {
    agentToken = (await api(`/api/agents/${enc(agentSid)}/token`, { method: "POST", body: "{}" })).token;
    await loadAgentInfo(); loadSystems();
    note("설치 스크립트를 만들었습니다. 이 창을 닫으면 토큰은 다시 볼 수 없습니다.");
  } catch (err) { alert(err.message); }
});
$("agentRevoke").addEventListener("click", async () => {
  if (!confirm("이 시스템의 자동 보고를 해제할까요? 설치된 스크립트의 보고는 모두 거부됩니다.")) return;
  const r = await api(`/api/agents/${enc(agentSid)}`, { method: "DELETE" });
  agentToken = ""; applyServerSystems(r.systems, { forceRender: true }); await loadAgentInfo();
  note("자동 보고를 해제했습니다.");
});

/* ───────── 단계(에디션) · 이 PC 자체 점검 · 메일 설정 ───────── */
let appInfo = { edition: 1, features: {} };
function applyEdition(h) {
  const prev = JSON.stringify(appInfo);
  appInfo = { edition: h.edition || 1, editionName: h.editionName || "단독", features: h.features || {}, shared: !!h.shared?.on };
  const sp = $("sharedPill");
  if (sp) {
    sp.hidden = !h.shared?.on;
    if (h.shared?.on) sp.dataset.tip = `공용 폴더 모드: 팀원이 같은 데이터를 함께 씁니다. 다른 사람이 바꾼 내용은 몇 초 안에 화면에 반영됩니다.\n나: ${h.shared.user} (${h.shared.pc})\n알림 메일 보내는 PC: ${h.shared.mailSender || "아직 없음 (메일 설정에서 지정)"}`;
  }
  if (h.shared?.on) startSharedWatch();
  const el = $("editionPill");
  if (el) {
    el.textContent = `${appInfo.edition}단계 · ${appInfo.editionName}`;
    el.dataset.tip = { 1: "1단계(단독): KISA 공지 알림 + 시스템 직접 입력 + 메일 수신", 2: "2단계(사이트별): 1단계 + 이 PC가 자기 버전을 매일 직접 점검 (네트워크 수신 없음)",
      3: `3단계(중앙 수집): 2단계 + 다른 서버의 버전 보고 받기 (${appInfo.features.receiver ? "켜짐" : "꺼짐: AGENT_RECEIVER=on 필요"})` }[appInfo.edition];
  }
  if (prev !== JSON.stringify(appInfo) && typeof renderSystems === "function" && edit) renderSystems();
}
function localBadge(s) {
  if (!appInfo.features.localCheck || !s.local) return "";
  const a = s.agent; const at = a?.lastReport?.source === "local" ? a.lastReportAt : "";
  return `<span class="badge agent-ok" data-tip="이 PC에서 매일 09:05에 버전을 직접 점검합니다.${at ? ` 마지막 점검: ${esc(fmtDateTime(at))}` : ""}">이 PC · 매일 자동 점검</span>`;
}
function systemToolButtons(s, si) {
  const out = [];
  if (appInfo.features.localCheck) {
    const isLocal = (data || []).find(x => x.id === s.id)?.local;
    out.push(isLocal
      ? `<button class="secondary" data-localrun="1" data-tip="이 PC에서 지금 버전을 점검해 바로 반영합니다.">지금 점검</button><button class="ghost bordered" data-localset="" data-tip="이 PC 자동 점검을 끕니다.">이 PC 지정 해제</button>`
      : `<button class="secondary" data-localset="${esc(s.id)}" data-tip="Security Watch가 설치된 이 PC의 시스템으로 지정하면, 매일 이 PC에서 직접 버전을 점검합니다. (네트워크로 아무것도 받지 않음)">이 PC로 지정</button>`);
  }
  if (appInfo.features.receiverRequested) out.push(`<button class="secondary" data-agent="${si}" data-tip="다른 서버에 보고 스크립트를 설치해 매일 버전을 받습니다. (3단계)">다른 서버 보고 받기</button>`);
  return out.join("");
}
document.addEventListener("click", async (e) => {
  const set = e.target.closest("[data-localset]");
  if (set) {
    try { const r = await api("/api/local-check", { method: "PUT", body: JSON.stringify({ systemId: set.dataset.localset }) }); applyServerSystems(r.systems, { forceRender: true });
      note(set.dataset.localset ? "이 PC로 지정했습니다. 지금 한 번 점검합니다." : "이 PC 자동 점검을 껐습니다.");
      if (set.dataset.localset) runLocal(); } catch (err) { alert(err.message); }
    return;
  }
  if (e.target.closest("[data-localrun]")) runLocal();
});
async function runLocal() {
  note("이 PC의 버전을 점검하는 중입니다…");
  try {
    const r = await api("/api/local-check/run", { method: "POST", body: "{}" });
    applyServerSystems(r.systems, { forceRender: true });
    note(`점검 완료: 바뀐 버전 ${r.applied.length}건${r.held.length ? `, 확인 필요 ${r.held.length}건` : ""}${r.failed.length ? `, 확인 실패 ${r.failed.length}건(${r.failed.join(", ")})` : ""}`);
  } catch (err) { alert("점검 실패: " + err.message); }
}
async function openMail() {
  const m = await api("/api/settings/mail");
  for (const k of ["host", "port", "user", "from", "to"]) $("mail_" + k).value = m[k] || "";
  $("mail_secure").checked = !!m.secure;
  $("mail_pass").value = ""; $("mail_pass").placeholder = m.hasPass ? "(저장됨 · 바꿀 때만 입력)" : "앱 비밀번호";
  const state = [m.configured ? (m.source === "env" ? "현재 .env 설정으로 발송 중입니다. 여기서 저장하면 화면 설정이 우선합니다." : "설정됨") : "아직 설정되지 않았습니다."];
  if (m.encrypted) state.push(`🔒 비밀번호는 ${m.backend}로 암호화해 저장했습니다. 이 PC의 이 Windows 계정에서만 풀 수 있습니다.`);
  else state.push(`🔒 비밀번호는 저장할 때 ${m.backend}로 암호화됩니다.`);
  if (m.passError) state.push("⚠ " + m.passError);
  if (m.envPlainPass) state.push("⚠ .env의 SMTP_PASS에 비밀번호가 평문으로 있습니다. 여기서 비밀번호를 저장한 뒤 .env에서 SMTP_PASS 줄을 지워 주세요.");
  $("mailState").innerHTML = state.map(x => `<div>${esc(x)}</div>`).join("");
  // 공용 폴더 모드: 알림 메일은 한 PC만 보냄
  $("mailSenderBox").hidden = !m.shared;
  if (m.shared) {
    $("mail_sender").checked = !!m.isMailSender || (!m.mailSender && !m.configured);
    $("mailSenderNote").textContent = m.isMailSender ? "지금 이 PC가 팀 알림 메일을 보내고 있습니다. 메일 설정(비밀번호 포함)은 이 PC에만 저장됩니다."
      : m.mailSender ? `지금은 ${m.mailSender} PC가 보내고 있습니다. 체크하고 저장하면 이 PC로 바뀝니다. 메일 설정은 PC마다 따로 저장됩니다.`
      : "아직 메일을 보내는 PC가 없습니다. 저장하면 이 PC가 보냅니다. 메일 설정은 PC마다 따로 저장됩니다.";
  }
  $("mailModal").showModal();
}
const MAIL_PRESETS = { gmail: ["smtp.gmail.com", 465, true], naver: ["smtp.naver.com", 465, true], outlook: ["smtp.office365.com", 587, false] };
document.addEventListener("click", (e) => {
  const p = e.target.closest("[data-mailpreset]"); if (!p) return;
  const [h, port, sec] = MAIL_PRESETS[p.dataset.mailpreset];
  $("mail_host").value = h; $("mail_port").value = port; $("mail_secure").checked = sec;
});
function mailForm() {
  return { host: $("mail_host").value, port: $("mail_port").value, secure: $("mail_secure").checked, user: $("mail_user").value,
    pass: $("mail_pass").value, from: $("mail_from").value || $("mail_user").value, to: $("mail_to").value,
    ...($("mailSenderBox").hidden ? {} : { sendFromHere: $("mail_sender").checked }) };
}
$("openMail").addEventListener("click", () => openMail().catch(err => alert(err.message)));
$("mailClose").addEventListener("click", () => $("mailModal").close());
$("mailSave").addEventListener("click", async () => {
  try { await api("/api/settings/mail", { method: "PUT", body: JSON.stringify(mailForm()) }); $("mailModal").close(); note("메일 설정을 저장했습니다."); }
  catch (err) { alert(err.message); }
});
$("mailTest").addEventListener("click", async () => {
  try {
    await api("/api/settings/mail", { method: "PUT", body: JSON.stringify(mailForm()) });
    $("mailState").textContent = "테스트 메일을 보내는 중…";
    await api("/api/settings/mail/test", { method: "POST", body: "{}" });
    $("mailState").textContent = "✓ 테스트 메일을 보냈습니다. 받은편지함(또는 스팸함)을 확인하세요.";
  } catch (err) { $("mailState").textContent = "✗ 실패: " + err.message; }
});

/* ───────── 버전 대장 ───────── */
const VLOG_SRC = { manual: "직접 입력", collect: "자동 수집", agent: "자동 보고", import: "일괄 등록", update: "업데이트 완료", undo: "업데이트 취소" };
let ledgerSort = { key: "system", dir: 1 };
const ledgerOpen = new Set();
function ledgerRows() {
  const rows = [];
  for (const s of data || []) for (const t of s.techs || []) {
    // 버전 대장 도입 전의 '업데이트 완료' 기록도 이력으로 보여 줌
    const log = t.versionLog?.length ? t.versionLog : (t.history || []).map(h => ({ at: h.at, from: h.from, to: h.to, source: "update" }));
    const lastAt = log.at(-1)?.at || t.updatedAt || "";
    const imp = impactCounts(t.posts || []);
    let state, kind;
    if (t.issue) { const a = actionOf(t); state = a.label; kind = a.kind; }
    else if (!t.currentVersion) { state = "버전 입력 필요"; kind = "nover"; }
    else { state = "이상 없음"; kind = "ok"; }
    rows.push({ s, t, log, lastAt, vuln: imp.vulnerable, unk: imp.unknown, open: (t.posts || []).length, state, kind,
      target: t.needsUpdate ? t.effectiveTarget : "" });
  }
  return rows;
}
function ledgerFiltered() {
  const q = ($("ledgerSearch")?.value || "").trim().toLowerCase();
  const f = $("ledgerFilter")?.value || "all";
  const since = Date.now() - 30 * 86400000;
  let rows = ledgerRows().filter(r => {
    if (q && ![r.s.name, r.t.name, r.t.currentVersion, r.target, ...(r.t.aliases || [])].join(" ").toLowerCase().includes(q)) return false;
    if (f === "update") return r.kind === "update";
    if (f === "vuln") return r.vuln > 0;
    if (f === "nover") return r.kind === "nover";
    if (f === "ok") return r.kind === "ok" || r.kind === "patched";
    if (f === "recent") return r.log.some(e => new Date(e.at).getTime() >= since);
    return true;
  });
  const { key, dir } = ledgerSort;
  const val = (r) => ({ system: r.s.name, tech: r.t.name, cur: r.t.currentVersion || "", target: r.target, state: r.state, vuln: r.vuln, open: r.open, last: r.lastAt })[key];
  rows.sort((a, b) => {
    const x = val(a), y = val(b);
    const c = typeof x === "number" ? x - y : String(x).localeCompare(String(y), "ko", { numeric: true });
    return c * dir || a.s.name.localeCompare(b.s.name, "ko") || a.t.name.localeCompare(b.t.name, "ko");
  });
  return rows;
}
function renderLedger() {
  const el = $("ledger"); if (!el) return;
  const all = ledgerRows().length;
  const rows = ledgerFiltered();
  $("ledgerCount").textContent = rows.length === all ? `${all}개 기술` : `${rows.length} / ${all}개 기술`;
  if (!all) { el.innerHTML = `<div class="empty">등록된 기술이 없습니다. <a href="#systems" data-goto="systems">시스템 관리</a>에서 먼저 등록하세요.</div>`; return; }
  const th = (k, label, tip = "") => `<th data-lsort="${k}" class="${ledgerSort.key === k ? "on" : ""}"${tip ? ` data-tip="${esc(tip)}"` : ""}>${label}${ledgerSort.key === k ? (ledgerSort.dir > 0 ? " ▴" : " ▾") : ""}</th>`;
  const stCls = { update: "st-update", nover: "st-nover", patched: "st-patched", check: "st-check", ok: "st-ok" };
  el.innerHTML = `<table class="ledger"><thead><tr>
    ${th("system", "시스템")}${th("tech", "기술")}${th("cur", "현재 버전")}${th("target", "업데이트할 버전", "미처리 KISA 공지로 자동 계산한 버전 (직접 지정한 값이 있으면 그 값)")}
    ${th("state", "상태")}${th("vuln", "조치할 공지", "지금 버전이 영향을 받아 업데이트 등 조치가 필요한 공지 수. 누르면 그 공지를 봅니다. 회색 '확인 필요'는 영향이 있는지 아직 판단하지 못한 공지입니다.")}${th("last", "마지막 변경")}<th>이력</th>
  </tr></thead><tbody>${rows.map((r, i) => {
    const key = `${r.s.id}|${r.t.id}`;
    // 시스템 순으로 볼 때는 같은 시스템 이름을 첫 줄에만 (묶음으로 보이게)
    const grouped = ledgerSort.key === "system";
    const firstOfSys = !grouped || i === 0 || rows[i - 1].s.id !== r.s.id;
    const isOpen = ledgerOpen.has(key);
    const hist = isOpen ? `<tr class="ledger-hist"><td colspan="8">${r.log.length
      ? `<ol>${[...r.log].reverse().map(e => `<li><span class="muted">${esc(fmtDateTime(e.at))}</span> <b>${esc(e.from || "(없음)")} → ${esc(e.to || "(없음)")}</b> <span class="src-tag">${esc(VLOG_SRC[e.source] || e.source || "")}</span></li>`).join("")}</ol>`
      : `<span class="muted">아직 기록된 버전 변경이 없습니다. 이제부터 현재 버전을 바꾸면 자동으로 기록됩니다.</span>`}</td></tr>` : "";
    return `<tr class="${grouped && firstOfSys && i ? "sys-first" : ""} ${grouped && !firstOfSys ? "sys-cont" : ""}">
      <td>${firstOfSys ? `<a class="sys-link" href="#systems" data-open="${esc(r.s.id)}" data-tip="시스템 관리에서 열기">${esc(r.s.name)}</a>` : ""}</td>
      <td><b>${esc(r.t.name)}</b></td>
      <td class="mono">${r.t.currentVersion ? esc(r.t.currentVersion) : `<span class="muted">미입력</span>`}</td>
      <td class="mono">${r.target ? `<b class="tgt">${esc(r.target)}</b>` : `<span class="muted">-</span>`}</td>
      <td><span class="state ${stCls[r.kind] || ""}">${esc(r.state)}</span></td>
      <td class="num">${r.vuln ? `<button class="linkish imp-sum imp-bad" data-lposts="${esc(r.t.name)}" data-tip="이 기술의 관련 공지 보기">${r.vuln}건</button>` : `<span class="muted">없음</span>`}${r.unk ? `<span class="muted small-note"> · 확인 필요 ${r.unk}</span>` : ""}</td>
      <td>${r.lastAt ? esc(fmtDate(r.lastAt)) : `<span class="muted">-</span>`}</td>
      <td>${r.log.length || isOpen ? `<button class="ghost small" data-lhist="${esc(key)}">${r.log.length}건 ${isOpen ? "▴" : "▾"}</button>` : `<span class="muted">-</span>`}</td>
    </tr>${hist}`;
  }).join("")}</tbody></table>`;
}
function ledgerCsv() {
  const q = csvCell; // 수식 인젝션 방지 포함
  const lines = [["시스템", "기술", "현재 버전", "업데이트할 버전", "상태", "조치할 공지", "확인 필요 공지", "마지막 변경", "변경 이력"].map(q).join(",")];
  for (const r of ledgerFiltered()) {
    const hist = r.log.map(e => `${toDateVal(e.at)} ${e.from || "(없음)"}→${e.to || "(없음)"} (${VLOG_SRC[e.source] || e.source})`).join(" | ");
    lines.push([r.s.name, r.t.name, r.t.currentVersion, r.target, r.state, r.vuln, r.unk, toDateVal(r.lastAt), hist].map(q).join(","));
  }
  downloadFile(`version-ledger-${todayStr()}.csv`, "\ufeff" + lines.join("\r\n"), "text/csv;charset=utf-8");
}
$("ledgerSearch").addEventListener("input", renderLedger);
$("ledgerFilter").addEventListener("change", renderLedger);
$("ledgerCsv").addEventListener("click", ledgerCsv);
$("ledger").addEventListener("click", (e) => {
  const s = e.target.closest("[data-lsort]");
  if (s) { const k = s.dataset.lsort; ledgerSort = { key: k, dir: ledgerSort.key === k ? -ledgerSort.dir : (["vuln", "open", "last"].includes(k) ? -1 : 1) }; renderLedger(); return; }
  const lp = e.target.closest("[data-lposts]");
  if (lp) { $("relevance").value = "matched"; $("status").value = "all"; $("search").value = lp.dataset.lposts; showTab("posts"); loadPosts(); return; }
  const h = e.target.closest("[data-lhist]");
  if (h) { const k = h.dataset.lhist; ledgerOpen.has(k) ? ledgerOpen.delete(k) : ledgerOpen.add(k); renderLedger(); }
});

/* ───────── 데이터 ───────── */
function fmtTime(d = new Date()) {
  const dt = d instanceof Date ? d : new Date(d);
  if (isNaN(dt)) return "";
  const p = (n) => String(n).padStart(2, "0");
  return `${p(dt.getHours())}:${p(dt.getMinutes())}:${p(dt.getSeconds())}`;
}
function markRefreshed(at = new Date()) {
  const el = $("lastRefresh");
  if (el) el.textContent = `${fmtTime(at)} 갱신`;
}

// 서버(src/summary.js)와 동일한 단일 수식으로 이슈 현황 수치 계산
function summarizeLocal(systems = []) {
  let totalTechs = 0, issueSystemCount = 0, issueItemCount = 0;
  let updateCount = 0, checkCount = 0, noverCount = 0, patchedCount = 0, manualOnlyUpdateCount = 0;
  const itemBySeverity = { critical: 0, high: 0, medium: 0, low: 0, none: 0 };
  const openPosts = new Map();
  for (const s of systems) {
    const techs = s.techs || [];
    totalTechs += techs.length;
    let sysHasIssue = false;
    for (const t of techs) {
      const posts = t.posts || [];
      if (!t.issue) continue;
      sysHasIssue = true;
      issueItemCount++;
      const a = actionOf(t);
      if (a.kind === "update") {
        updateCount++;
        if (!posts.length) manualOnlyUpdateCount++;
      } else if (a.kind === "check") checkCount++;
      else if (a.kind === "nover") noverCount++;
      else if (a.kind === "patched") patchedCount++;
      const sk = t.maxSeverity || "none";
      itemBySeverity[sk in itemBySeverity ? sk : "none"]++;
      for (const p of posts) if (!openPosts.has(p.id)) openPosts.set(p.id, p);
    }
    if (sysHasIssue) issueSystemCount++;
  }
  const postBySeverity = { critical: 0, high: 0, medium: 0, low: 0, none: 0 };
  for (const p of openPosts.values()) {
    const k = p.severity || "none";
    postBySeverity[k in postBySeverity ? k : "none"]++;
  }
  return {
    totalSystems: systems.length,
    totalTechs,
    issueSystemCount,
    issueItemCount,
    updateCount,
    checkCount,
    noverCount,
    patchedCount,
    manualOnlyUpdateCount,
    openPostCount: openPosts.size,
    criticalPostCount: postBySeverity.critical,
    highPostCount: postBySeverity.high,
    urgentPostCount: postBySeverity.critical + postBySeverity.high,
    mediumPostCount: postBySeverity.medium,
    lowPostCount: postBySeverity.low,
    nonePostCount: postBySeverity.none,
    itemBySeverity,
    postBySeverity
  };
}

function applyServerSystems(next, { forceRender = false, refreshedAt } = {}) {
  const nextJson = JSON.stringify(next);
  const changed = nextJson !== lastDataJson;
  lastDataJson = nextJson;
  data = next;
  markRefreshed(refreshedAt || new Date());
  if (!dirty) editBaseRev = lastSysRev;
  if (!dirty && (changed || forceRender)) { edit = structuredClone(data); renderSystems(); }
  if (changed || forceRender) { renderIssues(); renderLedger(); }
}
async function loadSystems(forceRender = false) {
  applyServerSystems(await api("/api/systems"), { forceRender });
}
async function loadStats() {
  const s = await api("/api/stats");
  $("postBadge").textContent = s.pending || "";
  return s;
}
// 시스템 관리는 자동 저장: 입력 칸을 벗어나거나(change) 잠시 입력을 멈추면 저장
// 이름이 빈 기술(방금 추가한 줄)은 저장에서 빼고 화면에는 그대로 둠
let editSeq = 0;          // 편집할 때마다 증가 (저장 중에 또 고쳤는지 확인)
let saveTimer = null;
let savePromise = null;
function setSaveState(state, msg = "") {
  const b = $("saveSys");
  const label = { idle: "✓ 자동 저장됨", pending: "저장 대기…", saving: "저장 중…", blocked: "⚠ 저장 안 됨", error: "⚠ 저장 실패" }[state];
  b.textContent = label;
  b.dataset.state = state;
  b.dataset.tip = msg || "시스템 관리의 변경 내용은 자동으로 저장됩니다. 눌러서 바로 저장할 수도 있습니다.";
}
function setDirty(v, delay = 1500) {
  dirty = v;
  if (!v) { clearTimeout(saveTimer); setSaveState("idle"); return; }
  editSeq++;
  setSaveState("pending");
  clearTimeout(saveTimer);
  if (delay !== null) saveTimer = setTimeout(() => saveAll(true).catch(() => {}), delay);
}
// 포커스와 커서 위치를 지키면서 시스템 목록 다시 그리기
function renderSystemsKeepFocus() {
  const a = document.activeElement;
  const sel = a?.closest?.("#systems") && a.dataset?.f
    ? `[data-s="${a.dataset.s}"]${a.dataset.t !== undefined ? `[data-t="${a.dataset.t}"]` : ":not([data-t])"}[data-f="${a.dataset.f}"]` : "";
  const caret = sel && typeof a.selectionStart === "number" ? [a.selectionStart, a.selectionEnd] : null;
  renderSystems();
  if (!sel) return;
  const el = document.querySelector(`#systems ${sel}`);
  if (!el) return;
  el.focus({ preventScroll: true });
  if (caret) try { el.setSelectionRange(...caret); } catch {}
}
async function saveAll(silent = false) {
  clearTimeout(saveTimer);
  if (savePromise) { await savePromise.catch(() => {}); if (!dirty) return; }
  // 추천 목록을 고르는 중이면 다 고른 뒤에 저장
  if (silent && !document.getElementById("suggestBox")?.hidden && document.activeElement?.matches?.('input[data-f="name"][data-t]')) { saveTimer = setTimeout(() => saveAll(true).catch(() => {}), 1200); return; }
  const emptySys = edit.find(s => !String(s.name || "").trim());
  if (emptySys) { setSaveState("blocked", "시스템 이름이 비어 있어 저장하지 않았습니다. 이름을 입력해 주세요."); return; }
  const seq = editSeq;
  // 이름 없는 기술(입력 중인 새 줄)은 서버에 보내지 않고 화면에 다시 붙임
  const blanks = new Map(edit.map(s => [s.id, s.techs.filter(t => !String(t.name || "").trim())]));
  const payload = edit.map(s => ({ ...s, techs: s.techs.filter(t => String(t.name || "").trim()) }));
  setSaveState("saving");
  savePromise = (async () => {
    const saved = await api("/api/systems", { method: "PUT", body: JSON.stringify(payload), headers: { "Content-Type": "application/json", "X-Base-Rev": editBaseRev } });
    if (seq !== editSeq) { applyServerSystems(saved); return; } // 저장 중에 또 고쳤으면 다음 저장에서 반영
    dirty = false;
    editBaseRev = lastSysRev;
    lastDataJson = JSON.stringify(saved);
    data = saved;
    edit = structuredClone(saved);
    for (const s of edit) s.techs.push(...(blanks.get(s.id) || []));
    renderSystemsKeepFocus();
    renderIssues();
    setSaveState("idle");
    loadPosts(); loadStats();
    if (!silent) note("저장했습니다.");
  })();
  try { await savePromise; }
  catch (err) { setSaveState("error", `저장 실패: ${err.message}`); if (!silent) alert("저장 실패: " + err.message); throw err; }
  finally {
    savePromise = null;
    if (dirty && seq !== editSeq) setDirty(true, 300);
  }
}

/* ───────── 이슈 탭 ───────── */
// 처리 상태별 색 구분용 키
const ST_KEY = { "미확인": "unread", "확인 중": "checking", "조치 필요": "needed", "조치 완료": "done", "영향 없음": "na" };
// 공지 상태: 드롭다운 대신 한 번 클릭으로 바꾸는 버튼 (단축키 1~5)
const ST_SHORT = { "미확인": "미확인", "확인 중": "확인 중", "조치 필요": "조치 필요", "조치 완료": "조치 완료", "영향 없음": "영향 없음" };
function statusSelect(p) {
  const closed = !OPEN_ST.has(p.status);
  return `<div class="post-ctrl" data-ctrl="${esc(p.id)}">
    <div class="st-seg" role="group" aria-label="처리 상태">${STATUSES.map((s, i) =>
      `<button type="button" class="st-btn st-${ST_KEY[s]} ${p.status === s ? "on" : ""}" data-set-st="${esc(s)}" data-pid="${esc(p.id)}" aria-pressed="${p.status === s}" data-tip="${esc(s)}(으)로 바꾸기 · 단축키 ${i + 1}">${ST_SHORT[s]}</button>`).join("")}</div>
    ${p.status_by ? `<span class="st-by" data-tip="${esc(`${p.status_by}님이 ${fmtWhen(p.status_at)}에 상태를 바꿨습니다.`)}">변경: ${esc(p.status_by)}</span>` : ""}
    <label class="act-date-wrap" ${closed ? "" : "hidden"} data-tip="조치 일자 (조치 완료·영향 없음으로 바꾸면 오늘 날짜가 자동 기록되며 직접 수정 가능)">조치일 <input type="date" class="act-date" data-post-date="${esc(p.id)}" value="${esc(toDateVal(p.action_date))}"></label>
  </div>`;
}// 펼친 공지 한 건: 이 시스템·기술에서만 처리하는 버튼 (공지 전체 상태는 보안공지 탭에서)
function postRow(p, newIds, key, kind) {
  const isNew = newIds.has(p.id);
  const done = kind === "update" ? "" : `<button class="ghost small" data-post-ack="${esc(key)}|${esc(p.id)}|done" data-tip="이 시스템에서 이 공지 조치를 마쳤습니다.">조치 완료</button>`;
  return `<div class="issue-post ${isNew ? "is-new" : ""}">
    <div class="issue-post-top">
      ${isNew ? `<span class="badge new">NEW</span>` : ""}
      ${sevBadge(p)}
      ${impactBadge(p)}
      <a href="${esc(safeUrl(p.link) || "#")}" target="_blank" rel="noopener" data-tip="KISA 원문 열기">${esc(p.title)}</a>
      <span class="muted">${esc(fmtDate(p.published_at))}</span>
      <span class="post-btns">${done}<button class="ghost small" data-post-ack="${esc(key)}|${esc(p.id)}|na" data-tip="이 시스템에는 해당하지 않는 공지입니다. (다른 시스템에는 그대로 남습니다)">영향 없음</button></span>
    </div>
    ${(p.cves?.length || p.versionHints?.length) ? `<div class="issue-hints">
      ${(p.cves || []).map(c => `<span class="badge cve">${esc(c)}</span>`).join("")}
      ${(p.versionHints || []).map(h => `<span class="hint">${esc(h)}</span>`).join("")}
    </div>` : ""}
  </div>`;
}

// 공지별 영향 판정 배지: 현재 버전과 공지의 영향 범위를 비교한 결과
const IMPACT = { vulnerable: ["취약", "imp-bad"], safe: ["해당 없음", "imp-ok"], unknown: ["확인 필요", "imp-unk"] };
function impactBadge(p) {
  const im = p.impact; if (!im || !IMPACT[im.verdict]) return "";
  const [label, cls] = IMPACT[im.verdict];
  return `<span class="badge impact ${cls}" data-tip="${esc(im.reason || "")}">${label}</span>`;
}
function impactCounts(posts) {
  const c = { vulnerable: 0, safe: 0, unknown: 0 };
  for (const p of posts) if (p.impact && c[p.impact.verdict] != null) c[p.impact.verdict]++;
  return c;
}
function impactSummary(t) {
  const c = impactCounts(t.posts || []);
  if (!c.vulnerable && !c.safe) return "";
  const parts = [];
  if (c.vulnerable) parts.push(`<span class="imp-sum imp-bad">취약 ${c.vulnerable}</span>`);
  if (c.safe) parts.push(`<span class="imp-sum imp-ok">해당 없음 ${c.safe}</span>`);
  if (c.unknown) parts.push(`<span class="imp-sum imp-unk">확인 필요 ${c.unknown}</span>`);
  return `<div class="imp-sums" data-tip="현재 버전 ${esc(t.currentVersion || "-")}을 각 공지의 영향 범위와 비교한 결과">${parts.join("")}</div>`;
}

// 펼친 관련 공지 목록: 같은 제목이 반복되면 최신 1건만 보이고 지난 공지는 접어 둠
function actPostsHtml(posts, newIds, key, kind) {
  if (!latestOnly()) return posts.map(p => postRow(p, newIds, key, kind)).join("");
  const byDate = [...posts].sort((a, b) => String(b.published_at || "").slice(0, 10).localeCompare(String(a.published_at || "").slice(0, 10)));
  const latestOf = new Map(groupSameTitle(byDate).map(g => [g.key, g]));
  // 심각도 순서는 그대로 두고, 각 제목 묶음이 처음 나오는 자리에 최신 공지를 놓음
  const seen = new Set();
  return posts.map(p => {
    const g = latestOf.get(titleKey(p.title) || p.id);
    if (!g || seen.has(g.key)) return "";
    seen.add(g.key);
    return postRow(g.latest, newIds, key, kind) + (g.older.length
      ? `<details class="older-group in-act"><summary><span>같은 제목의 지난 공지 ${g.older.length}건</span></summary>${g.older.map(o => postRow(o, newIds, key, kind)).join("")}</details>`
      : "");
  }).join("");
}

// 이슈 항목 1건(시스템 × 기술)의 상태와 해야 할 일
function actionOf(t) {
  const cur = t.currentVersion || "";
  if (t.needsUpdate) {
    const src = t.targetSource === "manual"
      ? `<span class="src-tag" data-tip="시스템 관리에서 직접 지정한 버전">직접 지정</span>`
      : `<span class="src-tag auto" data-tip="미처리 KISA 공지의 해결 버전 중 현재 버전과 같은 계열의 버전으로 자동 계산했습니다.">자동</span>`;
    // KB 번호가 있으면(MS 제품) 업데이트 받는 공식 페이지로 바로 연결
    const kb = /^\d{6,8}$/.test(String(t.autoTargetKb || "")) ? `<a class="kb-link" href="https://support.microsoft.com/help/${t.autoTargetKb}" target="_blank" rel="noopener noreferrer" data-tip="Microsoft 지원 페이지에서 이 업데이트(KB${t.autoTargetKb})의 내용과 다운로드 방법을 봅니다.">KB${t.autoTargetKb} ↗</a>` : "";
    return { kind: "update", label: "업데이트 필요", text: `<span class="vflow">${esc(cur || "버전 미입력")} <i>→</i> <b>${esc(t.effectiveTarget)}</b></span>${src}${kb}` };
  }
  if (!cur) return { kind: "nover", label: "버전 입력 필요", text: `<span class="act-verb">현재 버전을 입력하면 업데이트 대상인지 자동으로 판단합니다.</span>` };
  const fmt = verWarn(t);
  if (fmt && !fmt.startsWith("끝자리")) return { kind: "nover", label: "버전 형식 확인", text: `<span class="vflow">${esc(cur)}</span><span class="act-verb">${esc(fmt)} 시스템 관리에서 현재 버전을 고쳐 주세요.</span>` };
  if (t.patched) return { kind: "patched", label: "이미 해결됨", text: `<span class="vflow ok">${esc(cur)}</span><span class="act-verb">해결 버전 이상을 사용 중입니다. 확인만 하면 됩니다.</span>` };
  return { kind: "check", label: "영향 확인", text: `<span class="vflow">${esc(cur)}</span><span class="act-verb">공지에 해결 버전 정보가 없습니다. 원문을 보고 처리해 주세요.</span>` };
}

// 관련 공지 중 심각도가 가장 높은 것 (목록 순서는 '취약' 공지가 먼저라 따로 고름)
function topSeverityPost(posts = []) {
  return [...posts].sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || (b.severityScore ?? -1) - (a.severityScore ?? -1))[0];
}

function actScoreBox(p) {
  if (!p) return `<div class="act-sev"><b>—</b><small>미분류</small></div>`;
  const v = sevOf(p);
  const cls = SEV[v.key] ? `sev-${v.key}` : "";
  const est = v.source === "keyword";
  const tip = SEV[v.key]
    ? `심각도 ${SEV[v.key]} · 근거: ${v.detail || SEV_SOURCE[v.source] || "-"}${est ? " (CVSS 점수가 없어 취약점 유형으로 추정)" : ""}`
    : "CVE 점수나 취약점 유형 정보가 없어 심각도를 분류하지 못했습니다.";
  const val = v.score ? esc(v.score) : (est ? "추정" : "—");
  const sub = v.score ? "CVSS" : (SEV[v.key] || "미분류");
  return `<div class="act-sev ${cls}${est ? " est" : ""}" data-tip="${esc(tip)}"><b>${val}</b><small>${sub}</small></div>`;
}

function itemButtons(s, t, a, isOpen) {
  const key = `${s.id}|${t.id}`;
  const n = t.posts.length;
  const btns = [];
  if (a.kind === "update") btns.push(`<button class="done" data-done="${esc(key)}" data-tip="실제 업데이트를 마친 뒤 누르세요. 확인 창에서 정리될 공지를 보여 드립니다.">업데이트 완료</button>`);
  if (a.kind === "patched") btns.push(`<button class="done" data-item-ack="${esc(key)}|done" data-tip="관련 공지 ${n}건을 이 시스템에서 '조치 완료'로 정리합니다.">확인 완료</button>`);
  if (a.kind === "check") btns.push(`<button class="done" data-item-ack="${esc(key)}|done" data-tip="조치를 마쳤으면 누르세요. 관련 공지 ${n}건이 이 시스템에서 정리됩니다.">조치 완료</button>`);
  if (a.kind === "nover") btns.push(`<button class="secondary" data-open="${esc(s.id)}" data-tip="시스템 관리에서 현재 버전 입력">버전 입력</button>`);
  const safeIds = t.posts.filter(p => p.impact?.verdict === "safe").map(p => p.id);
  if (safeIds.length && safeIds.length < n) btns.push(`<button class="secondary" data-safe-ack="${esc(key)}" data-tip="현재 버전이 영향 범위 밖인 공지 ${safeIds.length}건만 '영향 없음'으로 정리합니다. 취약·확인 필요 공지는 남습니다.">해당 없음 ${safeIds.length}건 정리</button>`);
  if (n) btns.push(`<button class="ghost bordered" data-item-ack="${esc(key)}|na" data-tip="이 시스템에는 해당하지 않습니다. 관련 공지 ${n}건이 이 시스템에서만 정리됩니다.">영향 없음</button>`);
  if (n) btns.push(`<button class="btn-toggle ${isOpen ? "on" : ""}" data-actopen="${esc(key)}" data-tip="관련 공지를 펼쳐 한 건씩 확인·처리">공지 ${n}건 ${isOpen ? "▴" : "▾"}</button>`);
  return btns.join("");
}

const byUser = (u) => (u ? ` <span class="by-user">· ${esc(u)}</span>` : "");
const fmtWhen = (iso) => { const d = new Date(iso || ""); return isNaN(d) ? "" : d.toLocaleString("ko-KR", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" }); };
// 최근 처리 내역 (되돌리기 가능)
function recentActions() {
  const out = [];
  const since = Date.now() - 30 * 86400000;
  const t0 = (v) => { const d = new Date(/^\d{4}-\d{2}-\d{2}$/.test(v) ? v + "T23:59:59" : v); return isNaN(d) ? 0 : d.getTime(); };
  for (const s of data) for (const t of s.techs) {
    (t.history || []).forEach((h, i, arr) => {
      if (t0(h.at) < since) return;
      out.push({ at: h.at, s, t, html: `<b>${esc(h.from || "?")} → ${esc(h.to)}</b> 업데이트 완료${h.acked?.length ? ` · 공지 ${h.acked.length}건 정리` : ""}${byUser(h.user)}`,
        undo: i === arr.length - 1 && h.to === t.currentVersion ? `data-undo-update="${esc(s.id)}|${esc(t.id)}"` : "" });
    });
    const groups = new Map();
    for (const h of t.handled || []) {
      if (h.by !== "manual" || t0(h.at) < since) continue;
      const g = groups.get(h.at + h.status) || { at: h.at, status: h.status, items: [] };
      g.items.push(h); groups.set(h.at + h.status, g);
    }
    for (const g of groups.values()) {
      out.push({ at: g.at, s, t, html: `<b>${g.status === "na" ? "영향 없음" : "조치 완료"}</b> · ${esc(g.items[0].title)}${g.items.length > 1 ? ` 외 ${g.items.length - 1}건` : ""}${byUser(g.items[0].user)}`,
        undo: `data-unack="${esc(s.id)}|${esc(t.id)}|${esc(g.items.map(x => x.id).join(","))}"` });
    }
  }
  return out.sort((a, b) => t0(b.at) - t0(a.at)).slice(0, 8);
}

/* ───────── 조치 기한 · 오늘 할 일 ───────── */
function dueInfo(due) {
  if (!due) return null;
  const days = Math.round((new Date(due + "T00:00:00") - new Date(todayStr() + "T00:00:00")) / 86400000);
  return { days, over: days < 0, soon: days >= 0 && days <= 3, label: days < 0 ? `${-days}일 지연` : days === 0 ? "오늘 기한" : `D-${days}` };
}
function dueBadge(due) {
  const d = dueInfo(due); if (!d) return "";
  const cls = d.over ? "due-over" : d.soon ? "due-soon" : "due-ok";
  return `<span class="badge due ${cls}" data-tip="조치 기한 ${esc(due)} (공지를 안 날부터 긴급 7일 · 높음 14일 · 중간 30일 · 그 외 60일)">${d.label}</span>`;
}
let todayAll = false;
function todayTasks() {
  const tasks = [];
  for (const s of data || []) {
    const ag = s.agent;
    for (const h of ag?.held || []) {
      tasks.push({ pri: 1, sev: 9, due: "", s, t: { name: h.name }, kind: "held",
        what: `<span class="vflow">${esc(h.from || "-")} <i>→</i> <b>${esc(h.to)}</b></span> 자동 점검 결과 확인 필요 (${esc(h.reason)})`,
        btn: `<button class="done small" data-held="${esc(s.id)}|${esc(h.techId)}|1">적용</button> <button class="ghost small" data-held="${esc(s.id)}|${esc(h.techId)}|0">무시</button>` });
    }
    if (appInfo.features.receiverRequested && ag?.enabled && ag.lastReportAt && agentAge(ag.lastReportAt) > AGENT_STALE_H) {
      tasks.push({ pri: 2, sev: 9, due: "", s, t: null, what: `자동 보고 끊김 · 마지막 ${esc(fmtDateTime(ag.lastReportAt))}`, kind: "agent",
        btn: `<button class="secondary small" data-open="${esc(s.id)}">설정 확인</button>` });
    }
    for (const t of s.techs || []) {
      if (!t.issue) continue;
      const a = actionOf(t);
      const key = `${s.id}|${t.id}`;
      const d = dueInfo(t.dueAt);
      const c = impactCounts(t.posts || []);
      const sev = SEV_ORDER.indexOf(t.maxSeverity || "");
      const pri = d?.over ? 0 : d?.soon ? 1 : 2;
      if (a.kind === "update") {
        tasks.push({ pri, sev, due: t.dueAt, s, t, kind: "update",
          what: `<span class="vflow">${esc(t.currentVersion || "?")} <i>→</i> <b>${esc(t.effectiveTarget)}</b></span> 업데이트${c.vulnerable ? ` · 조치할 공지 ${c.vulnerable}건` : ""}`,
          btn: `<button class="done small" data-done="${esc(key)}" data-tip="업데이트를 마쳤으면 누르세요. 해결된 공지가 함께 정리됩니다.">업데이트 완료</button>` });
      } else if (a.kind === "nover") {
        tasks.push({ pri: 3, sev, due: "", s, t, kind: "nover", what: esc(a.label),
          btn: `<button class="secondary small" data-open="${esc(s.id)}">버전 입력</button>` });
      } else if (a.kind === "check" && (c.vulnerable || c.unknown)) {
        tasks.push({ pri, sev, due: t.dueAt, s, t, kind: "check", what: `공지 ${c.vulnerable + c.unknown}건 확인${c.vulnerable ? ` (취약 ${c.vulnerable})` : ""}`,
          btn: `<button class="secondary small" data-today-open="${esc(key)}">공지 보기</button>` });
      } else if (a.kind === "patched" || a.kind === "check") {
        tasks.push({ pri: 4, sev, due: "", s, t, kind: "patched", what: "이미 해결된 버전 · 확인만 하면 됩니다",
          btn: `<button class="ghost bordered small" data-item-ack="${esc(key)}|done">확인 완료</button>` });
      }
    }
  }
  return tasks.sort((x, y) => x.pri - y.pri || x.sev - y.sev || String(x.due || "9").localeCompare(String(y.due || "9")));
}
// 자동 점검·보고에서 온 확인 요청만 따로 (나머지 할 일은 아래 조치 목록 하나로 봄)
function renderToday() {
  const el = $("today"); if (!el) return;
  const tasks = (data || []).length ? todayTasks().filter(x => x.kind === "held" || x.kind === "agent") : [];
  el.hidden = !tasks.length;
  if (!tasks.length) return;
  const n = (f) => tasks.filter(f).length;
  const over = n(x => x.pri === 0), soon = n(x => x.pri === 1), upd = n(x => x.kind === "update"),
    chk = n(x => x.kind === "check"), nover = n(x => x.kind === "nover"), agent = n(x => x.kind === "agent"), held = n(x => x.kind === "held");
  const d = new Date();
  const head = `<div class="today-head"><h3>자동 점검 결과 확인 <span class="muted">${d.getMonth() + 1}월 ${d.getDate()}일</span></h3>
    <div class="today-chips">
      ${over ? `<span class="tchip t-over">기한 지남 ${over}</span>` : ""}
      ${soon ? `<span class="tchip t-soon">3일 안에 기한 ${soon}</span>` : ""}
      ${upd ? `<span class="tchip">업데이트 ${upd}</span>` : ""}
      ${chk ? `<span class="tchip">공지 확인 ${chk}</span>` : ""}
      ${nover ? `<span class="tchip">버전 입력 ${nover}</span>` : ""}
      ${agent ? `<span class="tchip t-over">자동 보고 끊김 ${agent}</span>` : ""}
      ${held ? `<span class="tchip t-soon">버전 변경 확인 ${held}</span>` : ""}
    </div></div>`;
  if (!tasks.length) { el.innerHTML = head + `<p class="today-done">✓ 오늘 할 일이 없습니다. 모든 시스템이 KISA 공지 기준으로 최신 상태입니다.</p>`; return; }
  const LIMIT = 6;
  const shown = todayAll ? tasks : tasks.slice(0, LIMIT);
  el.innerHTML = head + `<ol class="today-list">${shown.map(x => `<li class="today-row p${x.pri}">
      <span class="today-sev">${x.t?.maxSeverity ? `<span class="badge sev sev-${x.t.maxSeverity}">${SEV[x.t.maxSeverity]}</span>` : ""}</span>
      <span class="today-what"><b>${esc(x.t ? x.t.name : x.s.name)}</b>${x.t ? ` <a class="act-sys" href="#systems" data-open="${esc(x.s.id)}">${esc(x.s.name)}</a>` : ""}<span class="today-do">${x.what}</span></span>
      ${dueBadge(x.due)}
      <span class="today-btn">${x.btn}</span>
    </li>`).join("")}</ol>
    ${tasks.length > LIMIT ? `<button class="ghost small today-more" data-today-more>${todayAll ? "접기" : `${tasks.length - LIMIT}건 더 보기`}</button>` : ""}`;
}
document.addEventListener("click", (e) => {
  if (e.target.closest("[data-today-more]")) { todayAll = !todayAll; renderToday(); return; }
  const o = e.target.closest("[data-today-open]");
  if (o) {
    actOpen.add(o.dataset.todayOpen); renderIssues();
    document.querySelector(`[data-actopen="${CSS.escape(o.dataset.todayOpen)}"]`)?.closest(".act")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }
});

// 조치 항목의 종류 (필터·요약용): update 업데이트 · check 공지 확인 · nover 버전 입력 · patched 확인만
function itemKind(t, a = actionOf(t)) {
  if (a.kind === "check") { const c = impactCounts(t.posts || []); return c.vulnerable || c.unknown ? "check" : "patched"; }
  return a.kind;
}
const FILTERS = [
  ["all", "전체", "모든 조치 항목"],
  ["due", "기한 임박", "조치 기한이 지났거나 3일 안에 끝나는 항목"],
  ["update", "업데이트", "업데이트할 버전이 정해진 항목. 업데이트 후 '업데이트 완료'를 누르세요."],
  ["check", "공지 확인", "취약 여부를 공지 원문으로 확인해야 하는 항목"],
  ["nover", "버전 입력", "현재 버전이 없거나 형식이 맞지 않아 판단할 수 없는 항목"],
  ["patched", "확인만", "이미 해결된 버전을 쓰고 있어 확인만 하면 되는 항목"]
];
function matchFilter(f, x) {
  if (f === "all") return true;
  if (f === "due") { const d = dueInfo(x.t.dueAt); return !!(d && (d.over || d.soon)); }
  if (f.startsWith("sev:")) return (x.t.maxSeverity || "none") === f.slice(4);
  return x.kind === f;
}
// 맨 위 요약: 한 문장 상태 + 심각도 막대 + 종류별 필터
function renderHero(sum, allItems) {
  const el = $("hero"); if (!el) return;
  if (!(data || []).length) { el.innerHTML = ""; el.className = "hero"; return; }
  const n = (f) => allItems.filter(x => matchFilter(f, x)).length;
  const over = allItems.filter(x => dueInfo(x.t.dueAt)?.over).length;
  const crit = n("sev:critical");
  const level = !allItems.length ? "good" : (over || crit) ? "danger" : "warn";
  const title = !allItems.length ? "✓ 모든 시스템이 KISA 공지 기준으로 안전합니다"
    : `조치할 항목 ${allItems.length}건${over ? ` · 기한 지남 ${over}건` : crit ? ` · 긴급 ${crit}건` : ""}`;
  const first = allItems.find(x => dueInfo(x.t.dueAt)?.over) || allItems[0];
  const kindLabel = (k) => FILTERS.find(f => f[0] === k)?.[1] || "";
  const next = first ? `가장 먼저 <b>${esc(first.t.name)}</b> <span class="muted">(${esc(first.s.name)})</span> ${first.kind === "update" ? `${esc(first.t.currentVersion || "?")} → <b>${esc(first.t.effectiveTarget || "")}</b> 업데이트` : esc(kindLabel(first.kind))}` : "";
  const sevs = ["critical", "high", "medium", "low", "none"].map(k => ({ k, c: n("sev:" + k), label: k === "none" ? "미분류" : SEV[k] }));
  const bar = allItems.length ? `<div class="sev-stack" role="img" aria-label="심각도별 조치 항목">${sevs.filter(x => x.c).map(x =>
    `<button type="button" class="seg sev-${x.k}" style="flex:${x.c}" data-ifilter="sev:${x.k}" data-tip="${x.label} ${x.c}건만 보기"></button>`).join("")}</div>
    <div class="sev-legend">${sevs.map(x => `<button type="button" class="leg sev-${x.k} ${x.c ? "" : "is-zero"} ${issueFilter === "sev:" + x.k ? "on" : ""}" data-ifilter="sev:${x.k}" ${x.c ? "" : "disabled"}><i></i>${x.label} <b>${x.c}</b></button>`).join("")}</div>` : "";
  const tabs = allItems.length ? `<div class="ifilters" role="tablist">${FILTERS.map(([k, label, tip]) => {
    const c = n(k);
    if (k !== "all" && !c) return "";
    return `<button type="button" role="tab" aria-selected="${issueFilter === k}" class="ifilter ${issueFilter === k ? "on" : ""} ${k === "due" ? "is-due" : ""}" data-ifilter="${k}" data-tip="${esc(tip)}">${label}<b>${c}</b></button>`;
  }).join("")}</div>` : "";
  el.className = `hero card lv-${level}`;
  el.innerHTML = `<div class="hero-main">
      <div class="hero-text">
        <h3>${title}</h3>
        <p class="hero-sub">${next ? `<span class="hero-next">${next}</span>` : ""}
          <span class="hero-meta"><a href="#systems" data-goto="systems">시스템 ${sum.totalSystems}개 · 기술 ${sum.totalTechs}개</a> · <a href="#posts" data-hero-posts>미처리 관련 공지 ${sum.openPostCount}건</a></span></p>
      </div>
      <div class="hero-sev">${bar}</div>
    </div>${tabs}`;
}
document.addEventListener("click", (e) => {
  const f = e.target.closest("[data-ifilter]");
  if (f) { issueFilter = issueFilter === f.dataset.ifilter && f.dataset.ifilter !== "all" ? "all" : f.dataset.ifilter; renderIssues(); return; }
  if (e.target.closest("[data-hero-posts]")) { e.preventDefault(); $("relevance").value = "matched"; $("status").value = "all"; showTab("posts"); loadPosts(); }
});

function renderIssues() {
  renderToday();
  const sum = summarizeLocal(data);
  $("issueBadge").textContent = sum.issueItemCount || "";
  // 사이드바 '보안공지' 배지도 미처리 관련 공지(고유 건수)와 항상 일치시킴
  $("postBadge").textContent = sum.openPostCount || "";


  if (!data.length) {
    renderHero(sum, []);
    renderNewBanner(new Set());
    $("issues").innerHTML = `<div class="empty">등록된 시스템이 없습니다.<br><a href="#systems" data-goto="systems">시스템 관리</a>에서 시스템과 기술을 먼저 등록하세요.</div>`;
    return;
  }
  const newIds = getNewIds();
  renderNewBanner(newIds);

  // 시스템 × 기술 단위의 조치 항목: 심각도 등급 → CVSS 점수 내림차순 → 조치 유형 → 공지 수 순
  const allItems = data.flatMap(s => s.techs.filter(t => t.issue).map(t => { const a = actionOf(t); return { s, t, a, kind: itemKind(t, a) }; }));
  const kindRank = { update: 0, check: 1, nover: 2, patched: 3 };
  const scoreOf = (t) => Number(t.maxSeverityScore ?? t.posts?.[0]?.severityScore ?? -1);
  allItems.sort((x, y) => sevRank(x.t.maxSeverity) - sevRank(y.t.maxSeverity)
    || scoreOf(y.t) - scoreOf(x.t)
    || kindRank[x.a.kind] - kindRank[y.a.kind]
    || y.t.posts.length - x.t.posts.length
    || x.t.name.localeCompare(y.t.name));

  renderHero(sum, allItems);
  const items = allItems.filter(x => matchFilter(issueFilter, x));
  if (issueFilter === "due") items.sort((x, y) => String(x.t.dueAt).localeCompare(String(y.t.dueAt)));

  const groupCounts = new Map();
  for (const it of items) {
    const g = it.t.maxSeverity || "";
    groupCounts.set(g, (groupCounts.get(g) || 0) + 1);
  }

  const filterLabel = issueFilter === "all" ? "" : issueFilter.startsWith("sev:")
    ? `심각도 ${issueFilter === "sev:none" ? "미분류" : SEV[issueFilter.slice(4)]}만 보기` : `${FILTERS.find(f => f[0] === issueFilter)?.[1] || ""}만 보기`;
  const ok = data.filter(s => !s.issueCount).map(s => esc(s.name));
  const summary = allItems.length
    ? `<div class="act-toolbar">
        <div class="act-toolbar-left">
          <h3>조치 항목 ${items.length}건${issueFilter !== "all" ? ` <span class="act-toolbar-meta">(전체 ${allItems.length}건)</span>` : ""}</h3>
          ${filterLabel ? `<button type="button" class="filter-chip" data-clear-filter>${filterLabel} ×</button>` : ""}
        </div>
        <span class="act-toolbar-meta">시스템별 개별 처리 · 처리 후 되돌리기 가능</span>
      </div>`
    : "";

  let lastGroup = null;
  const rows = items.map(({ s, t, a }) => {
    const key = `${s.id}|${t.id}`;
    const g = t.maxSeverity || "";
    const head = g !== lastGroup
      ? `<div class="act-group sev-l-${g || "none"}"><span class="act-group-dot"></span><span>${g ? SEV[g] : "심각도 미분류"}</span><span class="act-group-cnt">${groupCounts.get(g)}건</span></div>` : "";
    lastGroup = g;
    const top = t.posts[0]; // 실제로 영향이 있는(취약) 공지가 맨 위
    const sevTop = topSeverityPost(t.posts);
    const isOpen = actOpen.has(key);
    const hasNew = t.posts.some(p => newIds.has(p.id));
    const stateTag = a.kind === "update" ? "" : `<span class="state st-${a.kind}">${a.label}</span>`;
    return `${head}<div class="act sev-l-${g || "none"} ${hasNew ? "is-new" : ""}">
      <div class="act-row">
        ${actScoreBox(sevTop)}
        <div class="act-body">
          <div class="act-title">${hasNew ? `<span class="badge new">NEW</span>` : ""}${dueBadge(t.dueAt)}<strong>${esc(t.name)}</strong><a class="act-sys" href="#systems" data-open="${esc(s.id)}" data-tip="시스템 관리에서 열기">${esc(s.name)}</a>${stateTag}</div>
          <div class="act-desc">${a.text}</div>
          ${impactSummary(t)}
          ${top ? `<button type="button" class="act-post-btn" data-actopen="${esc(key)}" data-tip="클릭하여 관련 공지 상세 ${isOpen ? "접기" : "펼치기"}"><span>${esc(top.title)}${t.posts.length > 1 ? ` 외 ${t.posts.length - 1}건` : ""}</span></button>` : ""}
        </div>
        <div class="act-btns">${itemButtons(s, t, a, isOpen)}</div>
      </div>
      ${isOpen ? `<div class="act-posts">${actPostsHtml(t.posts, newIds, key, a.kind)}</div>` : ""}
    </div>`;
  }).join("");

  const recent = recentActions();
  const recentHtml = recent.length ? `<h3 class="sec-title">최근 처리 <span class="muted small-note">최근 30일 · 잘못 눌렀다면 되돌리기</span></h3>
    <div class="card recent">${recent.map(r => `<div class="recent-row">
      <span class="muted recent-at">${esc(fmtDate(r.at))}</span>
      <span class="recent-what"><strong>${esc(r.t.name)}</strong> <span class="act-sys">${esc(r.s.name)}</span> ${r.html}</span>
      ${r.undo ? `<button class="ghost small" ${r.undo}>되돌리기</button>` : ""}
    </div>`).join("")}</div>` : "";

  const emptyBlock = !allItems.length
    ? `<div class="empty good">✓ 현재 조치가 필요한 항목이 없습니다.</div>`
    : `<div class="empty">선택한 조건(${esc(filterLabel)})에 해당하는 항목이 없습니다. <button type="button" class="ghost small" data-clear-filter>전체 보기</button></div>`;

  $("issues").innerHTML = (items.length ? summary + `<div class="card act-list">${rows}</div>` : (allItems.length ? summary : "") + emptyBlock)
    + (ok.length ? `<p class="muted ok-line">이상 없음: ${ok.join(" · ")}</p>` : "")
    + recentHtml;
}

function renderNewBanner(newIds = getNewIds()) {
  const box = $("newAlertBox");
  if (!box) return;
  if (!newIds.size) { box.hidden = true; box.innerHTML = ""; return; }
  const byPost = new Map();
  for (const s of data) for (const t of s.techs) for (const p of t.posts) {
    if (!newIds.has(p.id)) continue;
    const cur = byPost.get(p.id) || { post: p, targets: [] };
    cur.targets.push(`${s.name} › ${t.name}${t.currentVersion ? ` (${t.currentVersion})` : ""}`);
    byPost.set(p.id, cur);
  }
  const items = [...byPost.values()];
  if (!items.length) { box.hidden = true; box.innerHTML = ""; return; }
  box.hidden = false;
  box.innerHTML = `<div class="new-head">
      <div><span class="badge new">NEW</span> <strong>방금 감지된 신규 패치 정보 (${items.length}건)</strong> <span class="muted">기존 패치 목록과 구분해 먼저 확인하세요.</span></div>
      <button type="button" class="ghost small" id="ackAllNew" data-tip="신규 알림 강조를 모두 해제합니다. (기존 목록에는 그대로 유지)">모두 NEW 해제</button>
    </div>
    ${items.map(({ post: p, targets }) => `
      <div class="new-item">
        <div class="new-main">
          ${sevBadge(p)} <a href="${esc(safeUrl(p.link) || "#")}" target="_blank" rel="noopener">${esc(p.title)}</a>
          <div class="new-targets">영향 대상: <b>${esc(targets.join(" · "))}</b></div>
          ${(p.cves?.length || p.versionHints?.length) ? `<div class="issue-hints">
            ${(p.cves || []).map(c => `<span class="badge cve">${esc(c)}</span>`).join("")}
            ${(p.versionHints || []).map(h => `<span class="hint">${esc(h)}</span>`).join("")}
          </div>` : ""}
        </div>
        <div class="new-btns">
          <button type="button" class="small" data-ack="${esc(p.id)}|확인 중" data-tip="신규 알림을 끄고 '기존 진행 중(확인 중)'으로 옮깁니다.">확인 중으로 이동</button>
          <button type="button" class="secondary small" data-ack="${esc(p.id)}|영향 없음" data-tip="모든 시스템에서 이 공지를 '영향 없음'으로 처리하고 오늘 조치 일자를 기록합니다.">전체 영향 없음</button>
          <button type="button" class="ghost small" data-ack-only="${esc(p.id)}" data-tip="상태는 그대로 두고 NEW 표시만 끕니다.">NEW 해제</button>
        </div>
      </div>`).join("")}`;
}

/* ───────── 시스템 탭 ───────── */
// 현재 버전 입력 안내: 확인 방법 + KISA 공지 표기 예 + 형식이 안 맞을 때 경고
const kisaGuideCache = new Map(); // 기술명(소문자) → KISA 해결 버전 표기 { examples, kind, parts }
let kisaGuideTimer;
function kisaGuideOf(t) {
  const key = String(t.name || "").trim().toLowerCase();
  if (!key) return null;
  const saved = data.flatMap(s => s.techs).find(x => x.id === t.id);
  if (saved?.versionGuide && String(saved.name || "").trim().toLowerCase() === key) return saved.versionGuide;
  if (kisaGuideCache.has(key)) return kisaGuideCache.get(key);
  return null;
}
async function fetchKisaGuide(name) {
  const key = String(name || "").trim().toLowerCase();
  if (!key || kisaGuideCache.has(key)) return;
  try { kisaGuideCache.set(key, await api(`/api/version-guide?name=${enc(name.trim())}`)); }
  catch { kisaGuideCache.set(key, { examples: [], kind: "", parts: 0 }); }
}
const verKind = (v) => {
  const m = String(v || "").match(/\d+(?:\.\d+)*/);
  if (!m) return "";
  const a = m[0].split(".").map(Number);
  if (a.length === 1 && a[0] >= 1990 && a[0] <= 2099) return "year";
  return a[0] >= 1000 ? "build" : "version";
};
const verParts = (v) => (String(v || "").match(/\d+(?:\.\d+)*/)?.[0].split(".").length) || 0;
const KIND_LABEL = { year: "연도", build: "OS 빌드 번호", version: "버전 번호" };
// 입력한 현재 버전이 KISA 해결 버전과 비교 가능한지: 문제가 있으면 안내 문구, 없으면 ""
function verWarn(t) {
  const cur = String(t.currentVersion || "").trim();
  if (!cur) return "";
  const g = window.versionGuideFor?.(t.name);
  const k = kisaGuideOf(t);
  const ex = k?.examples?.[0]?.ver || g?.ex || "";
  const want = k?.kind || verKind(g?.ex);
  const have = verKind(cur);
  if (!have) return `숫자 버전이 없어 KISA 공지와 비교할 수 없습니다.${ex ? ` 예: ${ex}` : ""}`;
  if (want && have !== want) {
    return `KISA 공지는 ${KIND_LABEL[want]}(예: ${ex})로 표기합니다. ${KIND_LABEL[have]}로는 업데이트할 버전을 자동 계산할 수 없습니다.`;
  }
  const parts = k?.kind === have && k.parts ? k.parts : (g?.ex && verKind(g.ex) === have ? verParts(g.ex) : 0);
  if (have === "version" && parts && verParts(cur) < parts) {
    return `끝자리까지 입력해야 정확히 비교됩니다. (${k?.examples?.length ? "KISA 표기 " : ""}예: ${ex})`;
  }
  return "";
}
function verHintHtml(t) {
  if (!String(t.name || "").trim()) return "";
  const g = window.versionGuideFor?.(t.name);
  const k = kisaGuideOf(t);
  const warn = verWarn(t);
  const bits = [];
  if (g?.cmd) bits.push(`확인: <code>${esc(g.cmd)}</code>`);
  if (k?.examples?.length) bits.push(`KISA 표기: ${k.examples.map(e => `<b data-tip="${esc(`${e.product} · ${e.date} 공지`)}">${esc(e.ver)}</b>`).join(", ")}`);
  else if (g?.ex) bits.push(`입력 예: <b>${esc(g.ex)}</b> <span class="muted">(KISA 공지에 아직 표기 없음)</span>`);
  else bits.push(`<span class="muted">KISA 공지에 이 기술의 버전 표기가 아직 없습니다. 제품이 알려 주는 버전 전체(예: 1.2.3)를 입력하세요.</span>`);
  if (g?.note) bits.push(`<span class="muted">${esc(g.note)}</span>`);
  return `<div class="ver-hint${warn ? " warn" : ""}">${warn ? `<span class="ver-warn">⚠ ${esc(warn)}</span>` : ""}<span>${bits.join(" · ")}</span></div>`;
}
const verPlaceholder = (t) => {
  const ex = kisaGuideOf(t)?.examples?.[0]?.ver || window.versionGuideFor?.(t.name)?.ex;
  return ex ? `예: ${ex}` : "예: 1.2.3";
};

function targetCell(t) {
  const target = effTarget(t);
  if (target) {
    const manual = !!manualTarget(t);
    return `<span class="tgt warn"><b>${esc(target)}</b><span class="src-tag ${manual ? "" : "auto"}">${manual ? "직접 지정" : "자동"}</span></span>`;
  }
  if (t.patched) return `<span class="tgt good" data-tip="관련 KISA 공지의 해결 버전 이상을 사용 중입니다.">✓ 해결 버전 사용 중</span>`;
  if (!String(t.currentVersion || "").trim()) return `<span class="tgt muted" data-tip="현재 버전을 입력하면 관련 공지의 해결 버전과 비교해 자동으로 계산합니다.">현재 버전 입력 필요</span>`;
  if (verWarn(t) && !verWarn(t).startsWith("끝자리")) return `<span class="tgt warn-fmt" data-tip="${esc(verWarn(t))}">⚠ 버전 형식 확인</span>`;
  return `<span class="tgt muted" data-tip="관련 공지가 없거나 공지에 해결 버전 정보가 없습니다.">해결 버전 정보 없음</span>`;
}
function autoKeywordsOf(t) {
  const skip = new Set([String(t.name || "").toLowerCase(), ...(t.aliases || []).map(a => String(a).toLowerCase())]);
  return (t.keywords || []).filter(k => !skip.has(k));
}
function renderSystems() {
  if (!edit.length) {
    $("systems").innerHTML = `<div class="empty">아직 시스템이 없습니다. <b>+ 시스템 추가</b>로 시작하세요.<br><span class="muted">예: 클라우드 운영 서버, 내부 운영 서버, 개발 PC</span></div>`;
    return;
  }
  const postCount = new Map(data.flatMap(s => s.techs).map(t => [t.id, t.posts.length]));
  const isIssue = (t) => needs(t) || (postCount.get(t.id) || 0) > 0;
  const savedTech = new Map(data.flatMap(s => s.techs).map(t => [t.id, t]));
  // 업데이트가 필요 없지만 미처리 공지가 남은 기술: 이 시스템에서 공지를 정리하는 버튼
  const ackBtn = (s, t) => {
    const n = postCount.get(t.id) || 0;
    if (!n || needs(t)) return "";
    const saved = savedTech.get(t.id);
    if (saved && String(saved.currentVersion || "") !== String(t.currentVersion || "")) return "";
    const patched = !!saved?.patched;
    const tip = patched
      ? `해결 버전 이상을 사용 중입니다. 관련 공지 ${n}건을 이 시스템에서 '조치 완료'로 정리합니다.`
      : `조치를 마쳤으면 누르세요. 관련 공지 ${n}건을 이 시스템에서 '조치 완료'로 정리합니다.`;
    return `<button class="done small" data-item-ack="${esc(s.id)}|${esc(t.id)}|done" data-tip="${esc(tip)}">${patched ? "확인 완료" : "조치 완료"}</button>`;
  };
  $("systems").innerHTML = edit.map((s, si) => {
    const cnt = s.techs.filter(isIssue).length;
    const isOpen = open.has(s.id);
    return `<article class="card sys ${isOpen ? "open" : ""}">
      <button class="sys-head" data-toggle="${esc(s.id)}" data-tip="클릭해서 펼치기 / 접기">
        <span class="arrow">▸</span><strong>${esc(s.name || "(이름 없음)")}</strong>
        <span class="muted">기술 ${s.techs.length}개</span>
        ${cnt ? `<span class="badge warn">이슈 ${cnt}</span>` : `<span class="badge good">정상</span>`}
        ${appInfo.features.receiverRequested ? agentBadge(s.id) : ""}${localBadge((data || []).find(x => x.id === s.id) || {})}
        ${isOpen ? "" : `<span class="sys-chips">${s.techs.filter(t => String(t.name || "").trim()).map(t => {
          const tg = effTarget(t);
          const fmt = verWarn(t) && !verWarn(t).startsWith("끝자리");
          const cls = tg ? "upd" : fmt || !String(t.currentVersion || "").trim() ? "warn" : isIssue(t) ? "chk" : "ok";
          const ver = String(t.currentVersion || "").trim() || "버전?";
          return `<span class="sys-chip ${cls}">${esc(t.name)} <span>${esc(ver)}${tg ? ` → <b>${esc(tg)}</b>` : ""}</span></span>`;
        }).join("")}</span>`}
      </button>
      ${isOpen ? `<div class="sys-body">
        <div class="sys-name">
          <label>시스템 이름</label>
          <input data-s="${si}" data-f="name" value="${esc(s.name)}" placeholder="예: 클라우드 운영 서버" data-tip="시스템(서버/클라우드/장비) 이름">
          <span class="spacer"></span>
          ${systemToolButtons(s, si)}
          <button class="secondary" data-vercollect="${si}" data-tip="이 시스템에서 스크립트를 한 번 실행해 모든 기술의 현재 버전을 한꺼번에 채웁니다.">버전 자동 수집</button>
          <button class="ghost danger" data-delsys="${si}" data-tip="이 시스템과 하위 기술을 모두 삭제합니다. (저장 시 반영)">시스템 삭제</button>
        </div>
        <div class="trow thead">
          <span data-tip="소프트웨어/제품 이름. 이 이름(과 자동 키워드)으로 KISA 공지를 찾습니다.">기술</span>
          <span data-tip="지금 사용 중인 버전">현재 버전</span>
          <span data-tip="관련 KISA 공지의 해결 버전으로 자동 계산됩니다. 직접 지정하려면 '설정'을 여세요.">업데이트할 버전</span>
          <span></span>
        </div>
        ${s.techs.map((t, ti) => {
          const key = t.id;
          const adv = advOpen.has(key);
          const autoKw = autoKeywordsOf(t);
          const target = effTarget(t);
          return `<div class="tech ${isIssue(t) ? "issue-row" : ""}">
          <div class="trow">
            <input data-s="${si}" data-t="${ti}" data-f="name" value="${esc(t.name)}" autocomplete="off" placeholder="예: PostgreSQL (입력 시 KISA 추천)">
            <input data-s="${si}" data-t="${ti}" data-f="currentVersion" value="${esc(t.currentVersion)}" placeholder="${esc(verPlaceholder(t))}" data-tip="KISA 공지의 해결 버전과 같은 형식으로 입력하세요. 아래 안내 참고">
            <span class="tgt-cell">${targetCell(t)}</span>
            <span class="row-actions">
              <button class="done small" data-done="${esc(s.id)}|${esc(t.id)}" ${needs(t) ? "" : "hidden"} data-tip="업데이트를 마쳤으면 누르세요. 현재 버전이 ${esc(target || "업데이트할 버전")}(으)로 갱신됩니다.">완료</button>
              ${ackBtn(s, t)}
              <button class="ghost small ${adv ? "on" : ""}" data-adv="${esc(key)}" data-tip="추가 검색 키워드, 업데이트할 버전 직접 지정 (보통은 필요 없음)">설정 ${adv ? "▴" : "▾"}</button>
              <button class="ghost danger small" data-deltech="${si}|${ti}" data-tip="이 기술 삭제 (저장 시 반영)">삭제</button>
            </span>
          </div>
          <div class="ver-hint-slot">${verHintHtml(t)}</div>
          ${adv ? `<div class="tadv">
            <label>추가 검색 키워드
              <input data-s="${si}" data-t="${ti}" data-f="aliases" value="${esc((t.aliases || []).join(", "))}" placeholder="쉼표로 구분 (보통은 비워두세요)">
              <small>${autoKw.length ? `자동 적용 중: ${esc(autoKw.join(", "))}` : "기술명으로 자동 검색합니다."}</small>
            </label>
            <label>업데이트할 버전 직접 지정
              <input data-s="${si}" data-t="${ti}" data-f="targetVersion" value="${esc(t.targetVersion)}" placeholder="${esc(t.autoTarget ? `비워두면 자동 (${t.autoTarget})` : "비워두면 자동 계산")}">
              <small>자동 계산 값을 무시하고 싶을 때만 입력</small>
            </label>
            <div class="tadv-info">
              <span>최근 조치: <b>${esc(t.updatedAt ? fmtDate(t.updatedAt) : "기록 없음")}</b></span>
              <small>'완료'를 누르면 자동 기록됩니다. 보고서의 참고 링크는 관련 KISA 공지 링크가 자동으로 쓰입니다.</small>
            </div>
          </div>` : ""}
        </div>`;
        }).join("")}
        <button class="secondary small" data-addtech="${si}" data-tip="이 시스템에 기술을 추가합니다. 기술명과 현재 버전만 입력하면 됩니다.">+ 기술 추가</button>
      </div>` : ""}
    </article>`;
  }).join("");
}

document.addEventListener("input", (e) => {
  const el = e.target;
  if (el.dataset.s === undefined || !el.dataset.f) return;
  const s = edit[Number(el.dataset.s)];
  const isTech = el.dataset.t !== undefined;
  const obj = isTech ? s.techs[Number(el.dataset.t)] : s;
  const f = el.dataset.f;
  obj[f] = f === "aliases" ? el.value.split(",").map(x => x.trim()).filter(Boolean) : el.value;
  // 기술 이름은 입력을 마치고 칸을 벗어날 때 저장 (입력 중인 이름으로 공지를 검색하지 않도록)
  setDirty(true, isTech && f === "name" ? null : 2500);
  if (isTech && (f === "currentVersion" || f === "targetVersion")) {
    const row = el.closest(".tech");
    const doneBtn = row.querySelector("[data-done]");
    if (doneBtn) doneBtn.hidden = !needs(obj);
    const ackBtnEl = row.querySelector("[data-item-ack]");
    if (ackBtnEl) ackBtnEl.hidden = true;
    row.classList.toggle("issue-row", needs(obj));
    const cell = row.querySelector(".tgt-cell");
    if (cell) cell.innerHTML = targetCell(obj);
    const slot = row.querySelector(".ver-hint-slot");
    if (slot) slot.innerHTML = verHintHtml(obj);
    const postCount = new Map(data.flatMap(x => x.techs).map(t => [t.id, t.posts.length]));
    const cnt = s.techs.filter(t => needs(t) || (postCount.get(t.id) || 0) > 0).length;
    const badge = el.closest(".sys")?.querySelector(".sys-head .badge");
    if (badge) {
      badge.className = `badge ${cnt ? "warn" : "good"}`;
      badge.textContent = cnt ? `이슈 ${cnt}` : "정상";
    }
  }
});

let pendingDone = null;
async function complete(sid, tid) {
  try {
    if (dirty) await saveAll(true);
    const t = data.find(s => s.id === sid)?.techs.find(x => x.id === tid);
    const sys = data.find(s => s.id === sid);
    if (!t) return;
    const plan = await api(`/api/systems/${enc(sid)}/techs/${enc(tid)}/complete`);
    pendingDone = { sid, tid, name: t.name };
    $("doneInfo").innerHTML = `<b>${esc(t.name)}</b> · ${esc(sys?.name || "")}<br><span class="vflow">${esc(plan.from || "버전 미입력")} <i>→</i> <b>${esc(plan.target)}</b></span>`;
    const li = (list) => list.map(p => `<li>${esc(p.title)}</li>`).join("");
    $("donePlan").innerHTML = (plan.close.length ? `<p class="plan-ok">이 시스템에서 '조치 완료'로 정리되는 공지 ${plan.close.length}건</p><ul>${li(plan.close)}</ul>` : `<p class="muted">정리되는 공지가 없습니다.</p>`)
      + (plan.remain.length ? `<p class="plan-warn">더 높은 버전이 필요해 남는 공지 ${plan.remain.length}건</p><ul>${li(plan.remain)}</ul>` : "");
    $("doneDate").value = todayStr();
    $("doneModal").showModal();
  } catch (err) { alert("처리 실패: " + err.message); }
}
$("doneCancel").addEventListener("click", () => { pendingDone = null; $("doneModal").close(); });
$("doneForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!pendingDone) return;
  const { sid, tid, name } = pendingDone;
  const actionDate = $("doneDate").value || todayStr();
  $("doneModal").close();
  pendingDone = null;
  try {
    const updated = await api(`/api/systems/${enc(sid)}/techs/${enc(tid)}/complete`, {
      method: "POST", body: JSON.stringify({ actionDate })
    });
    setDirty(false);
    applyServerSystems(updated, { forceRender: true });
    loadStats(); loadPosts();
    const t = updated.find(x => x.id === sid)?.techs.find(x => x.id === tid);
    const h = t?.history?.at(-1);
    noteUndo(`${name} ${h?.from || "?"} → ${h?.to} 업데이트 완료${h?.acked?.length ? ` · 공지 ${h.acked.length}건 정리` : ""}`, () => undoUpdate(sid, tid, name));
  } catch (err) { alert("처리 실패: " + err.message); }
});
async function undoUpdate(sid, tid, name = "") {
  try {
    if (dirty) await saveAll(true);
    const updated = await api(`/api/systems/${enc(sid)}/techs/${enc(tid)}/undo`, { method: "POST", body: "{}" });
    applyServerSystems(updated, { forceRender: true });
    loadStats(); if (!$("tab-posts").hidden) loadPosts();
    note(`${name || "업데이트"} 완료 처리를 되돌렸습니다.`);
  } catch (err) { alert("되돌리기 실패: " + err.message); }
}
// 이 시스템·기술에서만 공지 처리 (postIds 생략 시 미처리 공지 전체)
async function ackItem(sid, tid, status, postIds) {
  const t = data.find(s => s.id === sid)?.techs.find(x => x.id === tid);
  try {
    const r = await api(`/api/systems/${enc(sid)}/techs/${enc(tid)}/ack`, {
      method: "POST", body: JSON.stringify({ status, ...(postIds ? { postIds } : {}) })
    });
    r.acked.forEach(clearNewId);
    applyServerSystems(r.systems, { forceRender: true });
    loadStats(); if (!$("tab-posts").hidden) loadPosts();
    noteUndo(`${t?.name || ""}: 공지 ${r.acked.length}건 '${status === "na" ? "영향 없음" : "조치 완료"}' 처리`, () => unackItem(sid, tid, r.acked));
  } catch (err) { alert("처리 실패: " + err.message); }
}
async function unackItem(sid, tid, postIds) {
  try {
    const updated = await api(`/api/systems/${enc(sid)}/techs/${enc(tid)}/unack`, { method: "POST", body: JSON.stringify({ postIds }) });
    applyServerSystems(updated, { forceRender: true });
    loadStats(); if (!$("tab-posts").hidden) loadPosts();
    note(`처리를 되돌렸습니다. (공지 ${postIds.length}건)`);
  } catch (err) { alert("되돌리기 실패: " + err.message); }
}

document.addEventListener("click", async (e) => {
  const statCard = e.target.closest("[data-stat-filter]");
  if (statCard) {
    const f = statCard.dataset.statFilter;
    if (f === "posts") {
      $("relevance").value = "matched";
      $("status").value = "all";
      showTab("posts");
      loadPosts();
    } else if (f === "systems") {
      showTab("systems");
    } else if (f === "all") {
      issueFilter = "all";
      renderIssues();
    } else {
      issueFilter = issueFilter === f ? "all" : f;
      renderIssues();
    }
    return;
  }
  const el = e.target.closest("button, a");
  if (!el) return;
  const d = el.dataset;
  if ("clearFilter" in d) {
    issueFilter = "all";
    renderIssues();
  }
  else if (el.id === "ackAllNew") {
    setNewIds(new Set()); renderIssues(); if (!$("tab-posts").hidden) loadPosts();
    note("신규 패치 알림 강조를 모두 해제했습니다.");
  }
  else if (d.ackOnly) {
    clearNewId(d.ackOnly); renderIssues(); if (!$("tab-posts").hidden) loadPosts();
  }
  else if (d.ack) {
    const [pid, st] = d.ack.split("|");
    clearNewId(pid);
    try {
      await api(`/api/posts/${enc(pid)}/status`, { method: "PATCH", body: JSON.stringify({ status: st }) });
      await Promise.all([loadSystems(), loadStats()]);
      if (!$("tab-posts").hidden) loadPosts();
      note(`'${st}' 상태로 변경했습니다.`);
    } catch (err) { alert("처리 실패: " + err.message); }
  }
  else if (d.goto) { e.preventDefault(); showTab(d.goto); }
  else if (d.open) {
    e.preventDefault(); open.add(d.open); renderSystems(); showTab("systems");
    document.querySelector(`[data-toggle="${CSS.escape(d.open)}"]`)?.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  else if (d.toggle) { open.has(d.toggle) ? open.delete(d.toggle) : open.add(d.toggle); renderSystems(); }
  else if (d.actopen) { actOpen.has(d.actopen) ? actOpen.delete(d.actopen) : actOpen.add(d.actopen); renderIssues(); }
  else if (d.adv) { advOpen.has(d.adv) ? advOpen.delete(d.adv) : advOpen.add(d.adv); renderSystems(); }
  else if (d.safeAck) {
    const [sid, tid] = d.safeAck.split("|");
    const t = data.find(x => x.id === sid)?.techs.find(x => x.id === tid);
    const ids = (t?.posts || []).filter(p => p.impact?.verdict === "safe").map(p => p.id);
    if (ids.length) await ackItem(sid, tid, "na", ids);
  }
  else if (d.itemAck) { const [sid, tid, st] = d.itemAck.split("|"); await ackItem(sid, tid, st); }
  else if (d.postAck) { const [sid, tid, pid, st] = d.postAck.split("|"); await ackItem(sid, tid, st, [pid]); }
  else if (d.undoUpdate) { const [sid, tid] = d.undoUpdate.split("|"); await undoUpdate(sid, tid); }
  else if (d.unack) { const [sid, tid, ids] = d.unack.split("|"); await unackItem(sid, tid, ids.split(",")); }
  else if (d.done) { const [sid, tid] = d.done.split("|"); complete(sid, tid); }
  else if (d.addtech) {
    const si = Number(d.addtech);
    edit[si].techs.push({ id: `tech-${Date.now()}-${++uidSeq}`, name: "", aliases: [], currentVersion: "", targetVersion: "", advisoryLink: "" });
    setDirty(true); renderSystems();
    const inputs = document.querySelectorAll(`input[data-s="${si}"][data-f="name"][data-t]`);
    inputs[inputs.length - 1]?.focus();
  }
  else if (d.deltech) {
    const [si, ti] = d.deltech.split("|").map(Number);
    const t = edit[si].techs[ti];
    if (t.name && !confirm(`'${t.name}' 기술을 삭제할까요?`)) return;
    edit[si].techs.splice(ti, 1); setDirty(true, 0); renderSystems();
  }
  else if (d.delsys) {
    const s = edit[Number(d.delsys)];
    if (!confirm(`'${s.name}' 시스템과 하위 기술 ${s.techs.length}개를 삭제할까요?`)) return;
    edit.splice(Number(d.delsys), 1); setDirty(true, 0); renderSystems();
  }
});

document.addEventListener("change", async (e) => {
  const el = e.target;
  if (el.dataset.postDate) {
    try {
      await api(`/api/posts/${enc(el.dataset.postDate)}/status`, { method: "PATCH", body: JSON.stringify({ actionDate: el.value }) });
      note(el.value ? `조치 일자를 ${el.value}로 저장했습니다.` : "조치 일자를 비웠습니다.");
      await loadSystems();
    } catch (err) { alert("조치 일자 저장 실패: " + err.message); }
  }
});

$("addSys").addEventListener("click", () => {
  const id = `sys-${Date.now()}`;
  edit.push({ id, name: "새 시스템", techs: [] });
  open.add(id); setDirty(true); renderSystems();
  const input = document.querySelector(`input[data-s="${edit.length - 1}"][data-f="name"]:not([data-t])`);
  input?.focus(); input?.select();
});
/* ───────── 버전 자동 수집 (스크립트 실행 결과 붙여넣기) ───────── */
let verSi = -1, verScriptKind = localStorage.getItem("sw.verScriptKind") || "ps", verChanges = [];
function openVerCollect(si) {
  verSi = si;
  $("verSysName").textContent = edit[si]?.name || "";
  $("verPaste").value = "";
  renderVerScript(); renderVerPreview();
  $("verModal").showModal();
}
function renderVerScript() {
  const s = edit[verSi];
  if (!s) return;
  document.querySelectorAll("[data-ver-kind]").forEach(b => b.classList.toggle("on", b.dataset.verKind === verScriptKind));
  const { script } = window.buildVersionScript(s.name, s.techs, verScriptKind);
  $("verScript").value = script;
}
// 붙여넣은 결과 → 기술별 새 버전
function parseVerPaste() {
  const s = edit[verSi];
  if (!s) return [];
  const byName = new Map(s.techs.map((t, ti) => [String(t.name || "").trim().toLowerCase(), ti]));
  const out = new Map();
  for (const line of $("verPaste").value.split(/\r?\n/)) {
    const m = line.match(/SW\|([^|]+)\|(.*)$/);
    if (!m) continue;
    const ti = byName.get(m[1].trim().toLowerCase());
    if (ti === undefined) continue;
    const t = s.techs[ti];
    const ver = window.pickVersion(window.versionGuideFor(t.name), m[2]);
    out.set(ti, { ti, name: t.name, from: String(t.currentVersion || ""), to: ver, raw: m[2].trim() });
  }
  return [...out.values()];
}
function renderVerPreview() {
  const rows = parseVerPaste();
  verChanges = rows.filter(r => r.to && r.to !== r.from);
  const s = edit[verSi];
  const seen = new Set(rows.map(r => r.ti));
  const missing = (s?.techs || []).filter((t, ti) => String(t.name || "").trim() && !seen.has(ti)).map(t => t.name);
  $("verApply").disabled = !verChanges.length;
  $("verApply").textContent = verChanges.length ? `버전 ${verChanges.length}개 적용` : "버전 적용";
  if (!rows.length) { $("verPreview").innerHTML = ""; return; }
  $("verPreview").innerHTML = `<div class="ver-prev">${rows.map(r => {
    const st = !r.to ? `<span class="muted" data-tip="${esc(r.raw.slice(0, 300))}">버전을 찾지 못함 (명령 실패)</span>`
      : r.to === r.from ? `<span class="muted">변경 없음</span>`
      : `<span class="vflow">${esc(r.from || "미입력")} <i>→</i> <b>${esc(r.to)}</b></span>`;
    return `<div class="ver-prev-row"><strong>${esc(r.name)}</strong>${st}</div>`;
  }).join("")}</div>${missing.length ? `<p class="muted small-note">결과가 없는 기술(직접 입력): ${esc(missing.join(", "))}</p>` : ""}`;
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-vercollect]");
  if (b) { openVerCollect(Number(b.dataset.vercollect)); return; }
  const k = e.target.closest("[data-ver-kind]");
  if (k) { verScriptKind = k.dataset.verKind; localStorage.setItem("sw.verScriptKind", verScriptKind); renderVerScript(); }
});
$("verPaste").addEventListener("input", renderVerPreview);
$("verCopy").addEventListener("click", () => copy($("verScript").value, "스크립트를 복사했습니다. 서버에서 실행해 주세요."));
$("verClose").addEventListener("click", () => $("verModal").close());
$("verCancel").addEventListener("click", () => $("verModal").close());
$("verApply").addEventListener("click", () => {
  const s = edit[verSi];
  if (!s || !verChanges.length) return;
  for (const c of verChanges) Object.assign(s.techs[c.ti], { currentVersion: c.to, versionSource: "collect" });
  $("verModal").close();
  open.add(s.id);
  renderSystems();
  setDirty(true, 0);
  note(`${s.name}: 버전 ${verChanges.length}개를 갱신했습니다. (${verChanges.map(c => `${c.name} ${c.to}`).join(", ")})`);
});

$("saveSys").addEventListener("click", async () => {
  try { await saveAll(); } catch {}
});
// 입력 칸을 벗어나면 바로 저장
document.addEventListener("change", (e) => {
  const el = e.target;
  if (el.closest?.("#systems") && el.dataset.s !== undefined && el.dataset.f && dirty) setDirty(true, 200);
});
// 창을 닫을 때(트레이에서 종료할 때 포함) 저장 안 한 변경이 있으면 바로 저장을 보내고 확인을 띄움
window.addEventListener("beforeunload", (e) => { if (dirty) { saveAll(true).catch(() => {}); e.preventDefault(); e.returnValue = ""; } });

/* ───────── KISA 기술 자동 추천 ───────── */
const sugBox = $("suggestBox");
let sugInput = null;
let sugItems = [];
let sugIdx = -1;
let sugSeq = 0;

function hideSuggest() {
  sugBox.hidden = true;
  sugInput = null;
  sugItems = [];
  sugIdx = -1;
}

function placeSuggest(input) {
  const r = input.getBoundingClientRect();
  const w = Math.max(320, r.width + 80);
  const left = Math.min(r.left, innerWidth - w - 12);
  sugBox.style.width = w + "px";
  sugBox.style.left = Math.max(8, left) + "px";
  const belowSpace = innerHeight - r.bottom - 12;
  if (belowSpace < 200 && r.top > 240) {
    sugBox.style.top = "";
    sugBox.style.bottom = (innerHeight - r.top + 4) + "px";
  } else {
    sugBox.style.bottom = "";
    sugBox.style.top = (r.bottom + 4) + "px";
  }
}

function renderSuggest() {
  if (!sugInput || !sugItems.length) { sugBox.hidden = true; return; }
  sugBox.innerHTML = `<div class="sug-head">KISA 공지 기반 추천 (클릭해 자동 입력)</div>` +
    sugItems.map((it, i) => `
      <button type="button" class="sug-item ${i === sugIdx ? "active" : ""}" data-sug="${i}">
        <div class="sug-top">
          <strong>${esc(it.name)}</strong>
          ${it.hasDetail ? `<span class="badge info">상세 분석</span>` : ""}
          <span class="muted">KISA ${it.count}건</span>
        </div>
        <div class="sug-meta">
          ${it.aliases?.length ? `<span>키워드: ${esc(it.aliases.slice(0, 4).join(", "))}</span>` : ""}
          ${it.latestFixed ? `<span class="sug-ver">권고: ${esc(it.latestFixed)}</span>` : ""}
        </div>
        ${it.postTitle ? `<div class="sug-post">${esc(it.postTitle)}</div>` : ""}
      </button>`).join("");
  placeSuggest(sugInput);
  sugBox.hidden = false;
}

async function openSuggest(input) {
  sugInput = input;
  const seq = ++sugSeq;
  try {
    const res = await api(`/api/catalog?q=${enc(input.value.trim())}`);
    if (seq !== sugSeq || sugInput !== input) return;
    sugItems = res.items || [];
    sugIdx = -1;
    renderSuggest();
  } catch { hideSuggest(); }
}

function applySuggest(i) {
  const it = sugItems[i];
  if (!it || !sugInput) return;
  const si = Number(sugInput.dataset.s), ti = Number(sugInput.dataset.t);
  const tech = edit[si]?.techs[ti];
  const row = sugInput.closest(".tech");
  if (!tech || !row) return;

  tech.name = it.name;
  sugInput.value = it.name;
  if (!tech.aliases?.length && it.aliases?.length) {
    tech.aliases = [...it.aliases];
    const al = row.querySelector('[data-f="aliases"]'); if (al) al.value = it.aliases.join(", ");
  }
  if (!tech.advisoryLink && it.advisoryLink) {
    tech.advisoryLink = it.advisoryLink;
    const lk = row.querySelector('[data-f="advisoryLink"]'); if (lk) lk.value = it.advisoryLink;
  }
  setDirty(true);
  hideSuggest();
  note(`'${it.name}' KISA 추천을 적용했습니다.${it.latestFixed ? ` (권고: ${it.latestFixed})` : ""}`);
}

document.addEventListener("focusin", (e) => {
  const el = e.target;
  if (el.matches?.('input[data-s][data-t][data-f="name"]')) openSuggest(el);
  else if (!el.closest?.("#suggestBox")) hideSuggest();
});
document.addEventListener("click", (e) => {
  const el = e.target;
  if (el.matches?.('input[data-s][data-t][data-f="name"]') && sugBox.hidden) openSuggest(el);
});
let sugInputTimer;
document.addEventListener("input", (e) => {
  const el = e.target;
  if (el.matches?.('input[data-s][data-t][data-f="name"]')) {
    clearTimeout(sugInputTimer);
    sugInputTimer = setTimeout(() => openSuggest(el), 120);
    clearTimeout(kisaGuideTimer);
    kisaGuideTimer = setTimeout(() => refreshVerHint(el), 400);
  }
});
// 기술명이 바뀌면 그 기술의 KISA 버전 표기를 가져와 입력 안내를 다시 그림
async function refreshVerHint(el) {
  const t = edit[Number(el.dataset.s)]?.techs[Number(el.dataset.t)];
  if (!t) return;
  await fetchKisaGuide(t.name);
  const row = el.closest(".tech");
  if (!row || !row.isConnected) return;
  const slot = row.querySelector(".ver-hint-slot");
  if (slot) slot.innerHTML = verHintHtml(t);
  const ver = row.querySelector('[data-f="currentVersion"]');
  if (ver) ver.placeholder = verPlaceholder(t);
  const cell = row.querySelector(".tgt-cell");
  if (cell) cell.innerHTML = targetCell(t);
}

document.addEventListener("keydown", (e) => {
  if (sugBox.hidden || !sugItems.length) return;
  if (e.key === "ArrowDown") { e.preventDefault(); sugIdx = (sugIdx + 1) % sugItems.length; renderSuggest(); sugBox.querySelector(".sug-item.active")?.scrollIntoView({ block: "nearest" }); }
  else if (e.key === "ArrowUp") { e.preventDefault(); sugIdx = sugIdx <= 0 ? sugItems.length - 1 : sugIdx - 1; renderSuggest(); sugBox.querySelector(".sug-item.active")?.scrollIntoView({ block: "nearest" }); }
  else if (e.key === "Enter" && sugIdx >= 0) { e.preventDefault(); applySuggest(sugIdx); }
  else if (e.key === "Escape") { hideSuggest(); }
});
sugBox.addEventListener("mousedown", (e) => {
  const btn = e.target.closest("[data-sug]");
  if (!btn) return;
  e.preventDefault();
  applySuggest(Number(btn.dataset.sug));
});
document.addEventListener("focusout", (e) => {
  if (e.target === sugInput) setTimeout(() => { if (!sugInput?.matches(":focus")) hideSuggest(); }, 120);
});
document.addEventListener("scroll", (e) => { if (sugInput && !sugBox.contains(e.target)) hideSuggest(); }, true);

$("syncCatalog").addEventListener("click", async () => {
  const b = $("syncCatalog");
  b.disabled = true; b.textContent = "추천 갱신 중...";
  try {
    const r = await api("/api/catalog/sync", { method: "POST" });
    note(`KISA 추천 목록 갱신 완료 (공지 ${r.count}건 / 추천 기술 ${r.total}개)`);
  } catch (err) { alert("추천 목록 갱신 실패: " + err.message); }
  finally { b.disabled = false; b.textContent = "KISA 추천 목록 갱신"; }
});

/* ───────── 텍스트 / GPT 결과 일괄 등록 ───────── */
let parsedItems = [];

const GPT_ASK_PROMPT = `아래 우리 시스템 설명(또는 구성 파일 내용)을 보고, KISA 보안공지 모니터링에 등록해야 할 OS·미들웨어·런타임·DB·주요 프레임워크 목록을 정리해 주세요.
- 한 줄에 하나씩 \`기술명 | 버전 | 검색키워드(영문/한글 쉼표 구분)\` 형식으로 출력
- 첫 줄에는 \`시스템: [시스템 이름]\` 표기
- 버전을 모르면 버전 칸은 비워 두세요.

[시스템 설명 / 구성]
(여기에 시스템 설명이나 package.json / docker-compose.yml 등을 붙여넣으세요)`;

function refreshImportDest() {
  $("importDest").innerHTML = `<option value="__new__">+ 새 시스템으로 추가</option>` +
    edit.map((s, i) => `<option value="${i}">기존: ${esc(s.name || "(이름 없음)")}</option>`).join("");
  $("importSysName").hidden = false;
}
$("importDest").addEventListener("change", () => {
  $("importSysName").hidden = $("importDest").value !== "__new__";
});

function renderImportPreview() {
  const box = $("importPreview");
  if (!parsedItems.length) {
    box.innerHTML = "";
    $("applyImport").disabled = true;
    return;
  }
  box.innerHTML = `<div class="imp-head">추출된 기술 (${parsedItems.length}건) — 필요 없는 항목은 체크를 해제하세요</div>
    <div class="imp-list">${parsedItems.map((it, i) => `
      <div class="imp-row">
        <input type="checkbox" data-imp-sel="${i}" ${it.checked !== false ? "checked" : ""}>
        <input data-imp-f="name" data-imp-i="${i}" value="${esc(it.name)}" placeholder="기술명">
        <input data-imp-f="currentVersion" data-imp-i="${i}" value="${esc(it.currentVersion)}" placeholder="현재 버전">
        <input data-imp-f="aliases" data-imp-i="${i}" value="${esc((it.aliases || []).join(", "))}" placeholder="검색 키워드">
        <span class="imp-kisa">${it.kisaCount ? `<span class="badge info">KISA ${it.kisaCount}건</span>` : `<span class="muted">신규</span>`}${it.latestFixed ? ` <span class="sug-ver">권고 ${esc(it.latestFixed)}</span>` : ""}</span>
      </div>`).join("")}
    </div>`;
  $("applyImport").disabled = false;
}

async function runImportParse() {
  const text = $("importText").value.trim();
  if (!text) return note("분석할 텍스트를 입력해 주세요.");
  try {
    const res = await api("/api/catalog/parse", { method: "POST", body: JSON.stringify({ text }) });
    if (res.systemName && $("importDest").value === "__new__" && !$("importSysName").value.trim()) {
      $("importSysName").value = res.systemName;
    }
    parsedItems = (res.items || []).map(it => ({ ...it, checked: true }));
    renderImportPreview();
    if (!parsedItems.length) note("추출된 기술이 없습니다. 줄바꿈으로 기술을 구분해 보세요.");
  } catch (err) { alert("분석 실패: " + err.message); }
}

$("openImport").addEventListener("click", () => {
  refreshImportDest();
  $("importText").value = "";
  $("importSysName").value = "";
  parsedItems = [];
  $("importPreview").innerHTML = "";
  $("applyImport").disabled = true;
  $("importModal").showModal();
});
$("importClose").addEventListener("click", () => $("importModal").close());
$("importCancel").addEventListener("click", () => $("importModal").close());
$("copyGptAsk").addEventListener("click", () => copy(GPT_ASK_PROMPT, "GPT 질의용 프롬프트를 복사했습니다. ChatGPT에 시스템 설명과 함께 붙여넣으세요."));
$("runParse").addEventListener("click", runImportParse);

let impTimer;
$("importText").addEventListener("input", () => {
  clearTimeout(impTimer);
  if ($("importText").value.trim().length >= 3) impTimer = setTimeout(runImportParse, 450);
});

$("importPreview").addEventListener("input", (e) => {
  const i = e.target.dataset.impI;
  if (i === undefined) return;
  const f = e.target.dataset.impF;
  parsedItems[Number(i)][f] = f === "aliases"
    ? e.target.value.split(",").map(x => x.trim()).filter(Boolean)
    : e.target.value;
});
$("importPreview").addEventListener("change", (e) => {
  const i = e.target.dataset.impSel;
  if (i !== undefined) parsedItems[Number(i)].checked = e.target.checked;
});

$("applyImport").addEventListener("click", () => {
  const chosen = parsedItems.filter(it => it.checked !== false && it.name.trim());
  if (!chosen.length) return note("적용할 기술을 하나 이상 선택해 주세요.");
  const dest = $("importDest").value;
  let targetSys;
  if (dest === "__new__") {
    const sysName = $("importSysName").value.trim() || "새 시스템";
    targetSys = { id: `sys-${Date.now()}`, name: sysName, techs: [] };
    edit.push(targetSys);
  } else {
    targetSys = edit[Number(dest)];
  }
  const existing = new Set(targetSys.techs.map(t => t.name.toLowerCase()));
  let added = 0;
  chosen.forEach((it) => {
    const name = it.name.trim();
    const key = name.toLowerCase();
    if (existing.has(key)) return;
    existing.add(key);
    targetSys.techs.push({
      id: `tech-${Date.now()}-${++uidSeq}`,
      name,
      aliases: [...new Set(it.aliases || [])],
      currentVersion: (it.currentVersion || "").trim(),
      targetVersion: "",
      advisoryLink: it.advisoryLink || "",
      updatedAt: "",
      versionSource: "import"
    });
    added++;
  });
  open.add(targetSys.id);
  setDirty(true);
  renderSystems();
  $("importModal").close();
  note(`'${targetSys.name}'에 ${added}개 기술을 채웠습니다. 자동 저장됩니다.`);
});

/* ───────── CSV 양식 · 불러오기 ───────── */
const CSV_HEAD = ["시스템", "기술", "검색키워드", "현재버전", "업데이트버전", "KISA링크"];
const CSV_EXAMPLE = [
  ["클라우드 운영 서버", "Windows Server", "windows, microsoft, 윈도우", "2022", "", ""],
  ["클라우드 운영 서버", "PostgreSQL", "postgres", "16.4", "", ""],
  ["내부 운영 서버", "Nginx", "nginx", "1.26.0", "1.26.2", "https://www.boho.or.kr/..."]
];
const csvCell = (v) => {
  let s = String(v ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return `"${s.replace(/"/g, '""')}"`;
};

// RFC 4180 형식 CSV 파싱 (따옴표, 쉼표, 줄바꿈 포함 값 지원)
function parseCsv(text) {
  const rows = [];
  let row = [], cell = "", quoted = false;
  const src = String(text).replace(/^\uFEFF/, "");
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (quoted) {
      if (c === '"') {
        if (src[i + 1] === '"') { cell += '"'; i++; }
        else quoted = false;
      } else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") { row.push(cell); cell = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && src[i + 1] === "\n") i++;
      row.push(cell); rows.push(row); row = []; cell = "";
    } else cell += c;
  }
  if (cell !== "" || row.length) { row.push(cell); rows.push(row); }
  return rows.filter(r => r.some(x => x.trim() !== ""));
}

// 엑셀 기본 저장(CP949)과 UTF-8 모두 지원
async function readCsvFile(file) {
  const buf = await file.arrayBuffer();
  try { return new TextDecoder("utf-8", { fatal: true }).decode(buf); }
  catch { return new TextDecoder("euc-kr").decode(buf); }
}

$("csvTemplate").addEventListener("click", () => {
  const rows = [CSV_HEAD];
  for (const s of edit) {
    for (const t of s.techs || []) {
      rows.push([s.name, t.name, (t.aliases || []).join(", "), t.currentVersion || "", t.targetVersion || "", t.advisoryLink || ""]);
    }
  }
  if (rows.length === 1) rows.push(...CSV_EXAMPLE);
  const csv = "\uFEFF" + rows.map(r => r.map(csvCell).join(",")).join("\r\n");
  downloadFile(`systems-template-${isoDay()}.csv`, csv, "text/csv;charset=utf-8");
  note("CSV 양식을 받았습니다. 엑셀에서 한 줄에 기술 하나씩 입력한 뒤 'CSV 불러오기'로 등록하세요.");
});

$("csvImport").addEventListener("click", () => { $("csvFile").value = ""; $("csvFile").click(); });
$("csvFile").addEventListener("change", async () => {
  const file = $("csvFile").files?.[0];
  if (!file) return;
  let rows;
  try { rows = parseCsv(await readCsvFile(file)); }
  catch (err) { return alert("CSV를 읽지 못했습니다: " + err.message); }
  if (!rows.length) return note("CSV에 내용이 없습니다.");

  const norm = (h) => String(h || "").replace(/\s+/g, "").toLowerCase();
  const head = rows[0].map(norm);
  const find = (...names) => head.findIndex(h => names.includes(h));
  let col = {
    sys: find("시스템", "시스템명", "system"),
    tech: find("기술", "기술명", "제품", "tech", "name"),
    aliases: find("검색키워드", "키워드", "aliases", "keywords"),
    cur: find("현재버전", "버전", "currentversion", "version"),
    target: find("업데이트버전", "목표버전", "targetversion"),
    link: find("kisa링크", "링크", "advisorylink", "link")
  };
  let body = rows.slice(1);
  if (col.sys < 0 || col.tech < 0) {
    // 머리글이 없으면 양식 순서(시스템, 기술, 키워드, 현재, 업데이트, 링크)로 간주
    col = { sys: 0, tech: 1, aliases: 2, cur: 3, target: 4, link: 5 };
    body = rows;
  }
  const get = (r, i) => {
    const v = i >= 0 ? String(r[i] ?? "").trim() : "";
    return /^'[=+\-@]/.test(v) ? v.slice(1) : v;
  };

  let addedSys = 0, addedTech = 0, updatedTech = 0, skipped = 0;
  for (const r of body) {
    const sysName = get(r, col.sys);
    const techName = get(r, col.tech);
    if (!sysName || !techName) { skipped++; continue; }
    let sys = edit.find(s => (s.name || "").trim().toLowerCase() === sysName.toLowerCase());
    if (!sys) {
      sys = { id: `sys-${Date.now()}-${++uidSeq}`, name: sysName, techs: [] };
      edit.push(sys);
      addedSys++;
    }
    sys.techs = sys.techs || [];
    const aliases = get(r, col.aliases).split(",").map(x => x.trim()).filter(Boolean);
    const link = get(r, col.link);
    const fields = {
      currentVersion: get(r, col.cur),
      targetVersion: get(r, col.target),
      advisoryLink: safeUrl(link) ? link : "",
      versionSource: "import"
    };
    let tech = sys.techs.find(t => (t.name || "").trim().toLowerCase() === techName.toLowerCase());
    if (tech) {
      // 비어 있지 않은 칸만 덮어씀
      for (const [k, v] of Object.entries(fields)) if (v) tech[k] = v;
      if (aliases.length) tech.aliases = [...new Set([...(tech.aliases || []), ...aliases])];
      updatedTech++;
    } else {
      sys.techs.push({ id: `tech-${Date.now()}-${++uidSeq}`, name: techName, aliases: [...new Set(aliases)], ...fields, updatedAt: "" });
      addedTech++;
    }
    open.add(sys.id);
  }
  if (!addedTech && !updatedTech) return note(`등록할 행이 없습니다. '시스템'과 '기술' 칸을 채워 주세요. (건너뜀 ${skipped}행)`);
  setDirty(true);
  renderSystems();
  note(`CSV 불러오기: 시스템 ${addedSys}개 추가, 기술 ${addedTech}개 추가 · ${updatedTech}개 수정${skipped ? `, ${skipped}행 건너뜀` : ""}. 자동 저장됩니다.`);
});

// 보안공지 목록의 일치 기술 칩: 이 공지가 그 기술(현재 버전)에 실제로 해당하는지 색과 문구로 표시
function techChip(t) {
  const im = t.impact || {};
  const fixed = versionsOf(im.fixed)[0] || "";
  const [cls, tag, why] = im.verdict === "vulnerable" ? ["chip-vuln", fixed ? `→ ${fixed}` : "취약", "현재 버전이 이 공지의 영향 범위에 들어갑니다. 업데이트가 필요합니다."]
    : im.verdict === "safe" ? ["chip-safe", "해당 없음", "현재 버전은 이 공지의 영향 범위 밖이거나 이미 해결 버전 이상입니다."]
    : ["", "", "공지의 버전 정보로 판단할 수 없습니다. 원문을 확인해 주세요."];
  return `<span class="chip ${cls}" data-tip="${esc(`사용 시스템: ${t.environment || "-"} · ${why}`)}">${esc(t.name)}${t.version ? ` · ${esc(t.version)}` : ""}${tag ? ` <b>${esc(tag)}</b>` : ""}</span>`;
}
const versionsOf = (txt) => String(txt || "").match(/\d+(?:\.\d+){1,3}/g) || [];

/* ───────── 백업 내보내기 · 가져오기 ───────── */
$("backupExport").addEventListener("click", async () => {
  if (dirty) await saveAll(true).catch(() => {});
  // 다른 내보내기와 같은 방식(내용을 받아 파일로 저장): 서버 주소로 바로 이동하는 방식은
  // 서버를 다시 시작하기 전이거나 오류일 때 브라우저에 '다운로드할 수 없음'만 나옴
  let text;
  try {
    const r = await fetch("/api/backup", { cache: "no-store" });
    if (r.status === 404) throw new Error("서버가 아직 예전 버전입니다. 트레이 아이콘 우클릭 → '서버 재시작' 후 다시 눌러 주세요.");
    text = await r.text();
    if (!r.ok) throw new Error((() => { try { return JSON.parse(text).error; } catch { return ""; } })() || `HTTP ${r.status}`);
    if (JSON.parse(text)?.app !== "security-watch") throw new Error("백업 내용을 만들지 못했습니다.");
  } catch (err) { return alert("백업 파일을 받지 못했습니다: " + err.message); }
  const b = JSON.parse(text);
  downloadFile(`security-watch-backup-${isoDay()}.json`, text, "application/json;charset=utf-8");
  note(`백업 파일을 받았습니다: 시스템 ${b.systems.length}개, 공지 처리 상태 ${(b.postStates || []).length}건 포함 (메일 비밀번호 제외). 사내 보안 문서로 보관하세요.`);
});
$("backupImport").addEventListener("click", () => { $("backupFile").value = ""; $("backupFile").click(); });
$("backupFile").addEventListener("change", async () => {
  const file = $("backupFile").files?.[0];
  if (!file) return;
  let b;
  try { b = JSON.parse(await file.text()); }
  catch { return alert("백업 파일을 읽지 못했습니다. Security Watch에서 받은 .json 파일인지 확인해 주세요."); }
  if (b?.app !== "security-watch" || !Array.isArray(b.systems)) return alert("Security Watch 백업 파일이 아닙니다.");
  const techs = b.systems.reduce((n, s) => n + (s.techs || []).length, 0);
  const when = b.createdAt ? new Date(b.createdAt).toLocaleString("ko-KR") : "알 수 없음";
  const ok = confirm(`이 백업으로 지금 데이터를 바꿀까요?\n\n만든 시각: ${when}\n시스템 ${b.systems.length}개 · 기술 ${techs}개 · 공지 처리 상태 ${(b.postStates || []).length}건\n\n지금 데이터는 바꾸기 전에 data/backups 폴더에 자동으로 저장됩니다.\n메일 비밀번호는 이 PC에 저장된 것을 그대로 씁니다.`);
  if (!ok) return;
  try {
    const r = await api("/api/backup/restore", { method: "POST", body: JSON.stringify(b) });
    clearTimeout(saveTimer);
    dirty = false;
    setSaveState("idle");
    await loadSystems(true);
    await loadStats();
    if (typeof loadPosts === "function") loadPosts();
    note(`백업을 가져왔습니다: 시스템 ${r.systems}개 · 기술 ${r.techs}개, 공지 처리 상태 ${r.applied}건 적용` +
      (r.pending ? ` · ${r.pending}건은 공지가 들어오면 자동 적용` : "") + `. 이전 데이터: data/backups/${r.safety}`);
  } catch (err) { alert("백업을 가져오지 못했습니다: " + err.message); }
});
async function refreshBackupInfo() {
  try {
    const i = await api("/api/backup/info");
    $("backupInfo").textContent = `매일 한 번 자동 저장 (최근 14일) · 마지막: ${i.lastAuto || "아직 없음"}\n${i.dir}`;
  } catch {}
}
$("backupInfo").closest(".menu").querySelector("[data-menu]").addEventListener("click", refreshBackupInfo);

/* ───────── 보고서 설정 · 복사 · 내보내기 ───────── */
const DEFAULT_TEMPLATE = `안녕하십니까
[작성자명] 연구원입니다.

KISA 보호나라에 게시된 보안 업데이트 권고와 관련하여 운영 환경의 적용 대상 및 보안 조치 진행 현황을 정리하였습니다.

1. Microsoft 정기 보안 업데이트 권고
- 공지일: 2026.00.00.
- 주요 내용: Microsoft 제품의 보안 취약점 개선
- 주요 영향: 권한 상승, 원격 코드 실행, 서비스 거부 등
- 주요 점검 대상:
    - 클라우드 운영 서버: Windows Server 2022
    - 내부 운영 서버: Windows Server 2019
    - 조치 사항: 정기점검 간 OS 보안 업데이트 진행

2. 최근 보안 업데이트 조치 현황
- GPU 드라이버 (워크스테이션): 550.54 -> 551.86 업데이트 완료(12월 12일)
- PostgreSQL 내부 테스트 DB: 보안 업데이트 완료(12월 15일)
- PostgreSQL 운영 DB: 업데이트 미적용 (추후 정기 점검 간 업데이트)

참고 자료
- [KISA Microsoft 정기 보안 업데이트 권고](https://www.boho.or.kr/kr/bbs/list.do?bbsId=B0000133&menuNo=205020)
- [KISA PostgreSQL 보안 업데이트 권고](https://www.boho.or.kr/kr/bbs/list.do?bbsId=B0000133&menuNo=205020)

이상입니다.
[작성자명] 드림`;

const AUTHOR_KEY = "sw-author";
// v2: 2026-12 보고서 양식 개편 (이전 키에 저장된 예전 양식 대신 새 기본 양식 사용)
const TPL_KEY = "sw-template-v2";
const getAuthor = () => ($("authorName")?.value || localStorage.getItem(AUTHOR_KEY) || "").trim();
const getTemplate = () => {
  const raw = $("tplBox")?.value || localStorage.getItem(TPL_KEY) || DEFAULT_TEMPLATE;
  const author = getAuthor();
  return author ? raw.replaceAll("[작성자명]", author) : raw;
};

$("authorName").value = localStorage.getItem(AUTHOR_KEY) || "";
$("tplBox").value = localStorage.getItem(TPL_KEY) || DEFAULT_TEMPLATE;
$("toggleCfg").addEventListener("click", () => {
  $("reportCfg").hidden = !$("reportCfg").hidden;
  if (!$("reportCfg").hidden) $("reportCfg").scrollIntoView({ behavior: "smooth", block: "start" });
});
$("authorName").addEventListener("input", () => localStorage.setItem(AUTHOR_KEY, $("authorName").value));
$("tplBox").addEventListener("input", () => localStorage.setItem(TPL_KEY, $("tplBox").value));
$("tplReset").addEventListener("click", () => {
  $("tplBox").value = DEFAULT_TEMPLATE;
  localStorage.removeItem(TPL_KEY);
  note("기본 보고서 양식으로 복원했습니다.");
});

function periodDays() { return Number($("reportDays")?.value ?? 30); }
function periodLabel(days) { return days > 0 ? `최근 ${days}일` : "전체 기간"; }

function parseLocalTime(v) {
  if (!v) return NaN;
  const d = /^\d{4}-\d{2}-\d{2}$/.test(v) ? new Date(v + "T00:00:00") : new Date(v);
  return d.getTime();
}

function collectReportItems(days = periodDays()) {
  const pending = [], done = [];
  let since = 0;
  if (days > 0) {
    const start = new Date();
    start.setHours(0, 0, 0, 0);
    start.setDate(start.getDate() - days);
    since = start.getTime();
  }
  for (const s of data) for (const t of s.techs) {
    if (t.issue) pending.push({ system: s.name, tech: t });
    for (const h of t.history || []) {
      const ts = parseLocalTime(h.at);
      if (!Number.isNaN(ts) && ts >= since) done.push({ system: s.name, tech: t, history: h });
    }
  }
  return { pending, done };
}

function reportData() {
  const days = periodDays();
  const { pending, done } = collectReportItems(days);
  const pLines = [];
  for (const { system, tech: t } of pending) {
    pLines.push(`- 시스템: ${system} / 기술: ${t.name} / 현재 버전: ${t.currentVersion || "미확인"} / 업데이트할 버전: ${t.needsUpdate ? t.effectiveTarget : (t.patched ? "해결 버전 사용 중" : "미정")}${linkOf(t) ? ` / KISA 링크: ${linkOf(t)}` : ""}`);
    for (const p of t.posts) {
      const cves = p.cves?.length ? `, CVE: ${p.cves.join(", ")}` : "";
      const hints = p.versionHints?.length ? `, 권고 버전: ${p.versionHints.join("; ")}` : "";
      const act = p.action_date ? `, 조치일: ${fmtDate(p.action_date)}` : "";
      pLines.push(`    · 관련 KISA 공지: ${p.title} (공지일: ${fmtDate(p.published_at) || "확인 필요"}, 심각도: ${sevText(p)}, 상태: ${p.status}${act}${cves}${hints}) ${p.link || ""}`);
    }
  }
  const dLines = done.map(({ system, tech: t, history: h }) =>
    `- 시스템: ${system} / 기술: ${t.name} / ${h.from || "?"} -> ${h.to} 업데이트 완료 (${fmtDate(h.at)})${t.advisoryLink ? ` / KISA 링크: ${t.advisoryLink}` : ""}`
  );
  return `[조치 필요 / 진행 중]\n${pLines.join("\n") || "- 없음"}\n\n[${periodLabel(days)} 업데이트 완료]\n${dLines.join("\n") || "- 없음"}`;
}
async function copy(text, message = "클립보드에 복사했습니다.") {
  try { await navigator.clipboard.writeText(text); }
  catch { const ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select(); document.execCommand("copy"); ta.remove(); }
  note(message);
}
$("copyData").addEventListener("click", () => copy(reportData(), "현황 데이터를 클립보드에 복사했습니다."));
$("copyPrompt").addEventListener("click", () => copy(
  `아래 [현황 데이터]를 바탕으로, [문서 양식 예시]와 같은 형식·어투의 한국어 보안 업데이트 조치 현황 보고 메일을 작성해 주세요.
- 같은 KISA 공지에 해당하는 항목은 하나의 번호 항목으로 묶고, 시스템별 점검 대상을 나열
- 양식 예시의 줄머리 기호(-), 들여쓰기, 빈 줄 구성을 그대로 따를 것 (점검 대상은 시스템별 하위 목록)
- 업데이트할 버전이 남은 항목은 "업데이트 미적용 (추후 정기 점검 간 업데이트)" 등으로, 완료 항목은 "A -> B 업데이트 완료(12월 12일)"처럼 완료 일자를 괄호로 표기
- 최근 완료 내역은 "최근 보안 업데이트 조치 현황" 항목에 모아서 정리
- 각 공지 항목의 "공지일" 다음 줄에 "- 심각도: 높음 (CVSS 8.8)"처럼 현황 데이터의 심각도를 표기하고, 심각도가 높은 공지부터 번호를 매김 ("추정"은 그대로 표기, "미분류"는 "[확인 필요]")
- 주요 내용·주요 영향 등 데이터에 없는 정보는 지어내지 말고 "[확인 필요]"로 표시
- 관련 KISA 공지 링크는 '참고 자료'에 포함

[현황 데이터]
${reportData()}

[문서 양식 예시]
${getTemplate()}`,
  "GPT 프롬프트를 클립보드에 복사했습니다. ChatGPT에 붙여넣으세요."));

function downloadFile(name, content, type) {
  const blob = new Blob([content], { type });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
const isoDay = todayStr;

$("expMd").addEventListener("click", () => {
  const days = periodDays();
  const { pending, done } = collectReportItems(days);
  const author = getAuthor();
  const lines = [
    `# 보안 업데이트 조치 현황 (${isoDay()})`,
    "",
    `- **작성일**: ${new Date().toLocaleDateString("ko-KR")}`,
    ...(author ? [`- **작성자**: ${author}`] : []),
    `- **조회 기간**: ${periodLabel(days)}`,
    `- **요약**: 조치 필요 ${pending.length}건 / 업데이트 완료 ${done.length}건`,
    "",
    "## 1. 조치 필요 / 진행 중",
    ""
  ];
  if (!pending.length) {
    lines.push("- 현재 조치가 필요한 항목이 없습니다.");
  } else {
    for (const { system, tech: t } of pending) {
      lines.push(`### ${system} — ${t.name}`);
      lines.push(`- **버전**: ${t.currentVersion || "미확인"}${t.needsUpdate ? ` → **${t.effectiveTarget}**` : ""}`);
      if (linkOf(t)) lines.push(`- **참고 링크**: ${linkOf(t)}`);
      for (const p of t.posts) {
        const act = p.action_date ? `, 조치일: ${fmtDate(p.action_date)}` : "";
        lines.push(`- **관련 공지**: [${p.title}](${p.link || "#"}) (${fmtDate(p.published_at) || "-"}, 상태: ${p.status}${act})`);
        lines.push(`  - **심각도**: ${sevText(p)}`);
        if (p.cves?.length) lines.push(`  - **CVE**: ${p.cves.join(", ")}`);
        if (p.versionHints?.length) lines.push(`  - **영향/해결 버전**: ${p.versionHints.join(" / ")}`);
      }
      lines.push("");
    }
  }
  lines.push(`## 2. 업데이트 완료 이력 (${periodLabel(days)})`, "");
  if (!done.length) {
    lines.push("- 해당 기간의 완료 이력이 없습니다.");
  } else {
    lines.push("| 시스템 | 기술 | 변경 전 | 변경 후 | 완료일 | 참고 링크 |");
    lines.push("|---|---|---|---|---|---|");
    const mdCell = (v) => String(v ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
    for (const { system, tech: t, history: h } of done) {
      lines.push(`| ${mdCell(system)} | ${mdCell(t.name)} | ${mdCell(h.from || "-")} | ${mdCell(h.to)} | ${mdCell(fmtDate(h.at))} | ${mdCell(t.advisoryLink || "-")} |`);
    }
  }
  downloadFile(`security-report-${isoDay()}.md`, lines.join("\n"), "text/markdown;charset=utf-8");
  note("Markdown 보고서를 다운로드했습니다.");
});

// 사람이 읽기 쉬운 엑셀 현황 파일 (내려받기 · 프로그램 폴더에도 자동 저장)
$("expXlsx").addEventListener("click", () => {
  const a = document.createElement("a");
  a.href = "/api/export/xlsx";
  a.download = "";
  document.body.appendChild(a); a.click(); a.remove();
  api("/api/export/status-file").then(i => note(i.file
    ? `엑셀 현황 파일을 내려받는 중입니다. 같은 내용이 프로그램 폴더의 ${i.file.split(/[\\/]/).pop()}에도 자동으로 저장되어 있습니다(데이터가 바뀌면 새로 고침).`
    : "엑셀 현황 파일을 내려받는 중입니다. 다운로드 폴더를 확인하세요.")).catch(() => note("엑셀 현황 파일을 내려받는 중입니다. 다운로드 폴더를 확인하세요."));
});

$("expCsv").addEventListener("click", () => {
  const days = periodDays();
  const { pending, done } = collectReportItems(days);
  // CSV 수식 인젝션 방지: =, +, -, @, 탭, CR로 시작하는 값은 앞에 '를 붙여 문자열로 취급
  const q = (v) => {
    let s = String(v ?? "");
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
  };
  const rows = [["구분", "시스템", "기술", "심각도", "현재/변경전버전", "목표/변경후버전", "일시", "상태", "관련KISA공지", "CVE", "KISA링크"]];
  for (const { system, tech: t } of pending) {
    const cves = [...new Set(t.posts.flatMap(p => p.cves || []))].join("; ");
    const titles = t.posts.map(p => p.title).join(" / ");
    const link = linkOf(t);
    const status = t.needsUpdate ? "업데이트 필요" : (t.posts[0]?.status || "공지 확인");
    rows.push(["조치필요", system, t.name, t.posts.length ? sevText(topSeverityPost(t.posts)) : "", t.currentVersion || "", t.effectiveTarget || "", "", status, titles, cves, link]);
  }
  for (const { system, tech: t, history: h } of done) {
    rows.push(["완료이력", system, t.name, "", h.from || "", h.to, fmtDate(h.at), "업데이트 완료", "", "", t.advisoryLink || ""]);
  }
  const csv = "\uFEFF" + rows.map(r => r.map(q).join(",")).join("\r\n");
  downloadFile(`security-history-${isoDay()}.csv`, csv, "text/csv;charset=utf-8");
  note("CSV 파일을 다운로드했습니다.");
});

/* ───────── 보안공지 탭 ───────── */
// terms: 검색어(노란색), kw: 내가 등록한 기술 키워드(파란색, 영문은 단어 경계로만)
function highlight(text, terms, kw = []) {
  const raw = String(text ?? "");
  const reEsc = (t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const cleanTerms = [...new Set(terms.map(t => String(t || "").trim()).filter(Boolean))];
  const kwTerms = [...new Set(kw.map(t => String(t || "").trim().toLowerCase()).filter(Boolean))];
  const all = [
    ...cleanTerms.map(t => ({ t, src: reEsc(t) })),
    ...kwTerms.map(t => ({ t, src: /^[\x00-\x7f]+$/.test(t) ? `(?<![a-z0-9])${reEsc(t)}(?![a-z0-9])` : reEsc(t) }))
  ].sort((a, b) => b.t.length - a.t.length);
  if (!all.length) return esc(raw);
  const searchSet = new Set(cleanTerms.map(t => t.toLowerCase()));
  const re = new RegExp(all.map(x => x.src).join("|"), "gi");
  let out = "";
  let last = 0;
  for (const m of raw.matchAll(re)) {
    if (!m[0]) { re.lastIndex++; continue; }
    if (m.index > last) out += esc(raw.slice(last, m.index));
    const low = m[0].toLowerCase();
    const isSearch = searchSet.has(low) || cleanTerms.some(t => low.includes(t.toLowerCase()));
    out += isSearch || !kwTerms.length ? `<mark>${esc(m[0])}</mark>` : `<mark class="kw">${esc(m[0])}</mark>`;
    last = m.index + m[0].length;
  }
  if (last < raw.length) out += esc(raw.slice(last));
  return out;
}
// 등록한 모든 기술의 검색 키워드 (기술명 + 자동 키워드 + 추가 키워드)
const myKeywords = () => [...new Set(data.flatMap(s => s.techs).flatMap(t => t.keywords || [t.name]).filter(Boolean))];
let postsSeq = 0;
// 같은 제목(예: 'Node.js 제품 보안 업데이트 권고')으로 반복되는 공지는 최신 1건만 앞에 두고 나머지는 접음
// posts는 최신순으로 정렬되어 있어야 함
const OPEN_ST = new Set(["미확인", "확인 중", "조치 필요"]);
const titleKey = (t) => String(t || "").replace(/\s+/g, " ").trim().toLowerCase();
function groupSameTitle(posts) {
  const map = new Map();
  const out = [];
  for (const p of posts) {
    const key = titleKey(p.title) || p.id;
    const g = map.get(key);
    if (g) g.older.push(p);
    else { const ng = { key, latest: p, older: [] }; map.set(key, ng); out.push(ng); }
  }
  return out;
}
const LATEST_ONLY = "sw.latestOnly";
function latestOnly() { return $("latestOnly")?.checked !== false; }

async function loadPosts() {
  const seq = ++postsSeq;
  const q = $("search").value.trim();
  const terms = q.split(/\s+/).filter(Boolean).slice(0, 8);
  // 검색어가 있으면 '관련 공지' 필터와 상관없이 전체 공지에서 찾음
  const rel = q ? "all" : $("relevance").value;
  const status = $("status").value;
  // 상태별 건수를 보여 주려고 상태는 화면에서 거름
  const params = new URLSearchParams({ q, relevance: rel, status: "all", severity: $("severity").value });
  const openDetails = new Set([...document.querySelectorAll("#posts details.post-detail[open]")].map(d => d.dataset.pid));
  const openGroups = new Set([...document.querySelectorAll("#posts details.older-group[open]")].map(d => d.dataset.group));
  let all, unmatched = [];
  try {
    [all, unmatched] = await Promise.all([
      api("/api/posts?" + params),
      rel === "matched" ? api("/api/posts?relevance=unmatched&status=all&severity=all&fields=brief") : Promise.resolve([])
    ]);
  }
  catch (err) { $("posts").innerHTML = `<div class="empty">공지를 불러오지 못했습니다: ${esc(err.message)}</div>`; return; }
  if (seq !== postsSeq) return; // 더 최근 검색이 있으면 이전 응답은 버림
  const posts = status === "all" ? all : all.filter(p => p.status === status);
  renderStatusChips(all, status);
  renderRelNotice(all, unmatched, rel === "matched" && !q);
  $("posts").className = `card list st-filter-${status === "all" ? "all" : ST_KEY[status]}`;
  const groups = latestOnly() ? groupSameTitle(posts) : posts.map(p => ({ key: p.id, latest: p, older: [] }));
  const folded = posts.length - groups.length;
  $("postCount").textContent = (q
    ? `'${q}' 검색 결과 ${posts.length}건 (전체 공지에서 검색)`
    : `${status === "all" ? "" : `'${status}' `}${posts.length}건`) + (folded ? ` · 지난 공지 ${folded}건 접힘` : "");
  const newIds = getNewIds();
  const kw = $("kwHl")?.checked === false ? [] : myKeywords();
  const article = (p, older = false) => {
    const isNew = newIds.has(p.id);
    const flash = lastChanged?.id === p.id ? "flash" : "";
    return `<article class="post st-${ST_KEY[p.status] || "unread"} ${isNew ? "is-new" : ""} ${older ? "is-older" : ""} ${flash} ${picked.has(p.id) ? "picked" : ""}" data-pid="${esc(p.id)}" tabindex="-1">
      <label class="pick" data-tip="선택해서 여러 공지를 한 번에 바꾸기 (Shift+클릭으로 범위 선택)"><input type="checkbox" data-pick="${esc(p.id)}" ${picked.has(p.id) ? "checked" : ""}></label>
      <div>
        <h3>${isNew ? `<span class="badge new">NEW</span> ` : ""}<a href="${esc(safeUrl(p.link) || "#")}" target="_blank" rel="noopener" data-tip="KISA 원문 열기">${highlight(p.title, terms, kw)}</a></h3>
        <div class="meta">${sevBadge(p)}<span>${esc(fmtDate(p.published_at) || "게시일 미확인")}</span>
          ${(p.matched_technologies || []).map(techChip).join("")}
          ${(p.cves || []).slice(0, 4).map(c => `<span class="badge cve">${highlight(c, terms)}</span>`).join("")}
          ${(p.cves?.length || 0) > 4 ? `<span class="muted">+${p.cves.length - 4} CVE</span>` : ""}
        </div>
        ${(p.content || p.extracted_versions?.length) ? `<details class="post-detail" data-pid="${esc(p.id)}"${openDetails.has(p.id) ? " open" : ""}><summary>상세 본문 및 권고 버전 보기</summary>
          ${p.extracted_versions?.length ? `<div class="ver-list">${p.extracted_versions.slice(0, 8).map(v => `<span>${highlight([v.cve, v.product, v.affected, v.fixed ? "→ " + v.fixed : ""].filter(Boolean).join(" | "), terms, kw)}</span>`).join("")}</div>` : ""}
          ${p.content ? `<pre>${highlight(p.content.slice(0, 1500), terms, kw)}${p.content.length > 1500 ? "\n..." : ""}</pre>` : ""}
        </details>` : ""}
        ${statusSelect(p)}
      </div>
    </article>`;
  };
  $("posts").innerHTML = posts.length ? groups.map(g => {
    if (!g.older.length) return article(g.latest);
    const openOld = g.older.filter(p => OPEN_ST.has(p.status));
    const bulk = openOld.length
      ? `<button type="button" class="ghost small" data-older-done="${esc(openOld.map(p => p.id).join(","))}" data-tip="최신 공지로 대체된 지난 공지 ${openOld.length}건을 '조치 완료'로 한 번에 정리합니다.">지난 공지 ${openOld.length}건 조치 완료</button>`
      : "";
    return article(g.latest) + `<details class="older-group" data-group="${esc(g.key)}"${openGroups.has(g.key) ? " open" : ""}>
      <summary><span>같은 제목의 지난 공지 ${g.older.length}건${openOld.length ? ` <span class="muted">(미처리 ${openOld.length}건)</span>` : ""}</span>${bulk}</summary>
      ${g.older.map(p => article(p, true)).join("")}
    </details>`;
  }).join("") : `<div class="empty">${q ? `'${esc(q)}'에 해당하는 공지가 없습니다.<br><span class="muted">다른 단어로 검색하거나 상태 필터를 '전체'로 바꿔 보세요.</span>` : status !== "all" ? `'${esc(status)}' 상태인 공지가 없습니다.` : "조건에 맞는 공지가 없습니다."}</div>`;
  for (const id of [...picked]) if (!all.some(p => p.id === id)) picked.delete(id);
  renderBulkBar();
  // 방금 상태를 바꾼 공지가 다른 필터로 빠졌으면 어디로 갔는지 알려 줌
  if (lastChanged && !posts.some(p => p.id === lastChanged.id) && status !== "all") {
    note(`'${lastChanged.status}'(으)로 바뀌어 '${status}' 목록에서 빠졌습니다. 위의 '${lastChanged.status}' 탭에서 볼 수 있습니다.`);
  }
  lastChanged = null;
}
let lastChanged = null; // { id, status } 방금 상태를 바꾼 공지 (다시 그릴 때 강조)

/* ───────── 공지 상태 바꾸기: 한 번 클릭 · 여러 개 선택 · 단축키 · 되돌리기 ───────── */
const picked = new Set();   // 선택한 공지 id
// 지금 화면에 보이는 공지 순서 (접힌 지난 공지는 제외) - 모두 선택·Shift 범위 선택용
const visibleIds = () => [...document.querySelectorAll("#posts [data-pick]")].filter(cb => !cb.closest("details:not([open])")).map(cb => cb.dataset.pick);
let lastPick = null, hoverPid = null;

function renderBulkBar() {
  const bar = $("bulkBar");
  if (!bar) return;
  const n = picked.size;
  const shown = visibleIds();
  const allOn = shown.length > 0 && shown.every(id => picked.has(id));
  $("pickAll").checked = allOn;
  $("pickAll").indeterminate = n > 0 && !allOn;
  bar.classList.toggle("on", n > 0);
  $("bulkCount").textContent = n ? `${n}건 선택` : "";
  bar.querySelectorAll("[data-bulk-st]").forEach(b => { b.disabled = !n; });
  $("bulkClear").hidden = !n;
  $("bulkHint").hidden = !!n;
}
function setPicked(id, on) {
  on ? picked.add(id) : picked.delete(id);
  const art = document.querySelector(`#posts article[data-pid="${CSS.escape(id)}"]`);
  art?.classList.toggle("picked", on);
  const cb = art?.querySelector("[data-pick]");
  if (cb) cb.checked = on;
}
// 화면을 먼저 바꾸고(바로 반응), 서버에 저장한 뒤 목록·통계를 새로 고침
async function changeStatus(ids, status, { undo = true } = {}) {
  ids = ids.filter(Boolean);
  if (!ids.length) return;
  for (const id of ids) {
    const art = document.querySelector(`#posts article[data-pid="${CSS.escape(id)}"]`);
    if (!art) continue;
    art.className = art.className.replace(/\bst-(unread|checking|needed|done|na)\b/, `st-${ST_KEY[status]}`);
    art.querySelectorAll("[data-set-st]").forEach(b => { const on = b.dataset.setSt === status; b.classList.toggle("on", on); b.setAttribute("aria-pressed", on); });
    art.querySelector(".act-date-wrap")?.toggleAttribute("hidden", OPEN_ST.has(status));
    clearNewId(id);
  }
  try {
    const r = await api("/api/posts/status", { method: "POST", body: JSON.stringify({ ids, status }) });
    const changed = r.changed.filter(c => c.before.status !== status);
    lastChanged = ids.length === 1 ? { id: ids[0], status } : null;
    if (undo && changed.length) {
      noteUndo(`${changed.length === 1 ? "공지 1건" : `공지 ${changed.length}건`}을 '${status}'(으)로 바꿨습니다.`, async () => {
        await api("/api/posts/status", { method: "POST", body: JSON.stringify({ items: changed.map(c => ({ id: c.id, status: c.before.status, actionDate: c.before.actionDate || "" })) }) });
        note("되돌렸습니다.");
        await Promise.all([loadSystems(), loadStats()]);
        loadPosts();
      });
    }
    await Promise.all([loadSystems(), loadStats()]);
    if (!$("tab-posts").hidden) loadPosts();
  } catch (err) { alert("상태 변경 실패: " + err.message); loadPosts(); }
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-set-st]");
  if (b) { e.preventDefault(); changeStatus([b.dataset.pid], b.dataset.setSt); return; }
  const bulk = e.target.closest("[data-bulk-st]");
  if (bulk) {
    const ids = [...picked];
    if (ids.length >= 20 && !confirm(`선택한 공지 ${ids.length}건을 '${bulk.dataset.bulkSt}'(으)로 바꿀까요?`)) return;
    picked.clear();
    changeStatus(ids, bulk.dataset.bulkSt);
    return;
  }
  if (e.target.closest("#bulkClear")) { [...picked].forEach(id => setPicked(id, false)); renderBulkBar(); }
});
document.addEventListener("click", (e) => {
  const cb = e.target.closest("[data-pick]");
  if (!cb) return;
  const id = cb.dataset.pick;
  if (e.shiftKey && lastPick && lastPick !== id) {
    const shown = visibleIds();
    const a = shown.indexOf(lastPick), b = shown.indexOf(id);
    if (a >= 0 && b >= 0) shown.slice(Math.min(a, b), Math.max(a, b) + 1).forEach(x => setPicked(x, cb.checked));
  } else setPicked(id, cb.checked);
  lastPick = id;
  renderBulkBar();
});
$("pickAll")?.addEventListener("change", (e) => { visibleIds().forEach(id => setPicked(id, e.target.checked)); renderBulkBar(); });
document.addEventListener("mouseover", (e) => { const a = e.target.closest("#posts article[data-pid]"); hoverPid = a ? a.dataset.pid : hoverPid; });
$("posts")?.addEventListener("mouseleave", () => { hoverPid = null; });
// 단축키: 1~5 = 미확인·확인 중·조치 필요·조치 완료·영향 없음 (선택한 공지가 있으면 그 공지들, 없으면 마우스가 올라간 공지), Esc = 선택 해제
document.addEventListener("keydown", (e) => {
  if ($("tab-posts").hidden || e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.target.closest?.("input:not([type=checkbox]), select, textarea") || document.querySelector("dialog[open]")) return;
  if (e.key === "Escape" && picked.size) { [...picked].forEach(id => setPicked(id, false)); renderBulkBar(); return; }
  const i = Number(e.key) - 1;
  if (!(i >= 0 && i < STATUSES.length)) return;
  const ids = picked.size ? [...picked] : (hoverPid ? [hoverPid] : []);
  if (!ids.length) { note("상태를 바꿀 공지에 마우스를 올리거나 체크한 뒤 1~5를 누르세요."); return; }
  e.preventDefault();
  if (picked.size) picked.clear();
  changeStatus(ids, STATUSES[i]);
});

// 상태 탭: 전체 · 미확인 · 확인 중 · 조치 필요 · 조치 완료 · 영향 없음 (건수 포함)
function renderStatusChips(all, cur) {
  const count = (s) => s === "all" ? all.length : all.filter(p => p.status === s).length;
  $("statusChips").innerHTML = ["all", ...STATUSES].map(s => {
    const key = s === "all" ? "all" : ST_KEY[s];
    const on = s === cur;
    return `<button type="button" role="tab" aria-selected="${on}" class="st-chip st-${key} ${on ? "on" : ""}" data-status-chip="${esc(s)}">
      <span class="dot"></span>${s === "all" ? "전체" : esc(s)}<b>${count(s)}</b></button>`;
  }).join("");
}
// '관련 공지'로 보는 중일 때, 그보다 최신인 비관련 공지가 있으면 안내
function renderRelNotice(matched, unmatched, show) {
  const box = $("relNotice");
  const latest = matched.reduce((m, p) => (p.published_at || "") > m ? p.published_at || "" : m, "");
  const newer = show ? unmatched.filter(p => (p.published_at || "") > latest) : [];
  box.hidden = !newer.length;
  if (!newer.length) return;
  box.innerHTML = `<span>ⓘ 등록한 기술과 관련 없어 숨겨진 <b>더 최근 공지 ${newer.length}건</b>이 있습니다.
    <span class="muted">(${esc(newer.slice(0, 2).map(p => `${fmtDate(p.published_at)} ${p.title}`).join(" · "))}${newer.length > 2 ? " 외" : ""})</span></span>
    <button type="button" class="ghost bordered small" data-show-all-posts>전체 공지 보기</button>`;
}
document.addEventListener("click", (e) => {
  const chip = e.target.closest("[data-status-chip]");
  if (chip) { $("status").value = chip.dataset.statusChip; loadPosts(); return; }
  if (e.target.closest("[data-show-all-posts]")) { $("relevance").value = "all"; loadPosts(); }
});
let searchTimer;
$("search").addEventListener("input", () => { clearTimeout(searchTimer); searchTimer = setTimeout(loadPosts, 250); });
// 지난 공지 가져오기 (KISA 게시판 목록에서)
document.addEventListener("click", async (e) => {
  const item = e.target.closest("[data-backfill]");
  if (!item) return;
  item.closest(".menu-pop").hidden = true;
  const b = $("backfillBtn");
  const label = b.textContent;
  b.disabled = true; b.textContent = "가져오는 중...";
  try {
    const r = await api("/api/backfill", { method: "POST", body: JSON.stringify({ days: Number(item.dataset.backfill) }) });
    note(r.inserted ? `지난 공지 ${r.inserted}건을 가져왔습니다. (내 기술 관련 ${r.matched}건)` : "새로 가져올 지난 공지가 없습니다.");
    await loadSystems(); await Promise.all([loadStats(), loadPosts()]);
  } catch (err) { alert("지난 공지 가져오기 실패: " + err.message); }
  finally { b.disabled = false; b.textContent = label; }
});
$("relevance").addEventListener("change", loadPosts);
$("severity").addEventListener("change", loadPosts);
$("status").addEventListener("change", loadPosts);
$("kwHl")?.addEventListener("change", loadPosts);
if ($("latestOnly")) {
  $("latestOnly").checked = localStorage.getItem(LATEST_ONLY) !== "0";
  $("latestOnly").addEventListener("change", () => { localStorage.setItem(LATEST_ONLY, $("latestOnly").checked ? "1" : "0"); loadPosts(); });
}
// 지난 공지 일괄 '조치 완료'
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-older-done]");
  if (!b) return;
  e.preventDefault(); e.stopPropagation(); // summary 안의 버튼이라 접기/펼치기가 같이 일어나지 않게
  const ids = b.dataset.olderDone.split(",").filter(Boolean);
  if (!ids.length || !confirm(`최신 공지로 대체된 지난 공지 ${ids.length}건을 '조치 완료'로 바꿀까요?\n(각 공지의 상태는 나중에 다시 바꿀 수 있습니다)`)) return;
  b.disabled = true;
  try {
    await api("/api/posts/status", { method: "POST", body: JSON.stringify({ ids, status: "조치 완료" }) });
    ids.forEach(clearNewId);
    note(`지난 공지 ${ids.length}건을 '조치 완료'로 정리했습니다.`);
    await Promise.all([loadSystems(), loadStats()]);
    loadPosts();
  } catch (err) { alert("지난 공지 정리 실패: " + err.message); b.disabled = false; }
});

$("refreshIssues")?.addEventListener("click", async () => {
  const b = $("refreshIssues");
  b.disabled = true; b.textContent = "갱신 중...";
  try {
    const r = await api("/api/refresh", { method: "POST", body: "{}" });
    applyServerSystems(r.systems, { forceRender: true, refreshedAt: r.refreshedAt });
    $("postBadge").textContent = r.stats?.pending || "";
    if (!$("tab-posts").hidden) loadPosts();
    await health();
    checkNew();
    const s = r.stats?.summary;
    note(s
      ? `갱신 완료 · 이슈 시스템 ${s.issueSystemCount} / 조치 항목 ${s.issueItemCount} / 미처리 공지 ${s.openPostCount}${r.enriching ? " (CVSS 조회 진행 중)" : ""}`
      : "최신 상태로 갱신했습니다.");
  } catch (err) { alert("갱신 실패: " + err.message); }
  finally { b.disabled = false; b.textContent = "↻ 갱신"; }
});

$("collect").addEventListener("click", async () => {
  const b = $("collect");
  b.disabled = true; b.textContent = "수집 중...";
  try {
    const r = await api("/api/collect", { method: "POST" });
    note(r.skipped ? "이미 수집 중입니다." : `수집 완료 · 신규 ${r.inserted}건 / 관련 ${r.matched}건 / 메일 ${r.notified}건`);
    await loadSystems(true); await Promise.all([loadStats(), loadPosts(), health()]);
    checkNew();
  } catch (err) { alert("수집 실패: " + err.message); }
  finally { b.disabled = false; b.textContent = "↻ 지금 수집"; }
});

/* ───────── 알림 (우하단) ───────── */
// 되돌리기 버튼이 있는 알림 (8초)
function noteUndo(text, onUndo) {
  const el = document.createElement("div");
  el.className = "toast info undo";
  el.innerHTML = `<span></span><button type="button" class="toast-undo">되돌리기</button>`;
  el.querySelector("span").textContent = text;
  el.querySelector("button").addEventListener("click", () => { el.remove(); onUndo(); });
  $("toasts").appendChild(el);
  setTimeout(() => el.remove(), 8000);
}
function note(text) {
  const el = document.createElement("div");
  el.className = "toast info";
  el.textContent = text;
  $("toasts").appendChild(el);
  setTimeout(() => el.remove(), 3500);
}
function alertToast(p) {
  const techs = (p.matched_technologies || []).map(t => t.name).join(", ");
  const el = document.createElement("div");
  el.className = "toast is-alert";
  el.innerHTML = `<button class="toast-x" data-tip="알림 닫기">×</button>
    <div class="toast-tag">NEW · 신규 패치 감지</div>
    <a href="${esc(safeUrl(p.link) || "#")}" target="_blank" rel="noopener">${esc(p.title)}</a>
    <div class="toast-tech">영향 기술: ${esc(techs || "-")}</div>
    <div class="toast-act"><button type="button" class="toast-go">이슈 탭에서 확인</button></div>`;
  el.querySelector(".toast-x").addEventListener("click", () => el.remove());
  el.querySelector(".toast-go").addEventListener("click", () => {
    el.remove(); showTab("issues");
    $("newAlertBox")?.scrollIntoView({ behavior: "smooth", block: "start" });
  });
  $("toasts").appendChild(el);
  if ("Notification" in window && Notification.permission === "granted") {
    try { new Notification("신규 보안 패치: " + techs, { body: p.title }); } catch {}
  }
}
const loadSeen = () => loadJson(SEEN, null);
async function checkNew(forceId = null) {
  try {
    const posts = await api("/api/posts?relevance=matched&fields=brief");
    const stored = loadSeen();
    const seen = new Set(stored || []);
    const newIds = getNewIds();
    let added = false;
    if (stored) {
      // 게시일이 7일 넘게 지난 공지(지난 공지 가져오기로 들어온 것)는 '새 공지' 알림에서 제외
      const recent = (p) => !p.published_at || Date.now() - new Date(p.published_at).getTime() < 7 * 86400000;
      const fresh = posts.filter(p => !seen.has(p.id) && (recent(p) || p.id === forceId));
      fresh.forEach(p => { newIds.add(p.id); added = true; });
      fresh.slice(0, 5).forEach(alertToast);
    }
    posts.forEach(p => seen.add(p.id));
    localStorage.setItem(SEEN, JSON.stringify([...seen]));
    if (added) {
      setNewIds(newIds);
      renderIssues();
      if (!$("tab-posts").hidden) loadPosts();
    }
  } catch (err) { console.error(err); }
}
$("testToast").addEventListener("click", () => {
  if ("Notification" in window && Notification.permission === "default") Notification.requestPermission();
  alertToast({ title: "[테스트] Microsoft 12월 정기 보안 업데이트 권고", link: "https://www.boho.or.kr/kr/bbs/list.do?bbsId=B0000133&menuNo=205020", matched_technologies: [{ name: "Windows Server" }] });
});
$("simulate").addEventListener("click", async () => {
  const posts = await api("/api/posts?relevance=matched&fields=brief");
  const target = posts.find(p => p.status !== "조치 완료" && p.status !== "영향 없음") || posts[0];
  if (!target) return note("관련 공지가 아직 없습니다. '알림 테스트'를 사용하세요.");
  const seen = new Set(loadJson(SEEN, []) || []);
  seen.delete(target.id);
  localStorage.setItem(SEEN, JSON.stringify([...seen]));
  // 시뮬레이션은 게시일이 7일 넘은 공지여도 알림 (예전엔 오래된 공지를 고르면 아무것도 안 떴음)
  checkNew(target.id);
});

/* ───────── 툴팁 ───────── */
const tip = $("tip");
let tipEl = null;
function placeTip(e) {
  const pad = 14, w = tip.offsetWidth, h = tip.offsetHeight;
  let x = e.clientX + pad, y = e.clientY + pad;
  if (x + w > innerWidth - 8) x = e.clientX - w - pad;
  if (y + h > innerHeight - 8) y = e.clientY - h - pad;
  tip.style.left = Math.max(8, x) + "px"; tip.style.top = Math.max(8, y) + "px";
}
const hideTip = () => { tipEl = null; tip.classList.remove("show"); };
document.addEventListener("mouseover", (e) => {
  const el = e.target.closest?.("[data-tip]");
  if (el === tipEl) return;
  tipEl = el;
  if (!el) return hideTip();
  tip.textContent = el.dataset.tip; tip.classList.add("show"); placeTip(e);
});
document.addEventListener("mousemove", (e) => { if (tipEl) placeTip(e); });
document.addEventListener("scroll", hideTip, true);
document.addEventListener("click", hideTip, true);
window.addEventListener("resize", hideTip);

/* ───────── 가이드 ───────── */
const GUIDE = "sw-guide-hidden";
if (localStorage.getItem(GUIDE) === "1") $("guide").hidden = true;
$("guideClose").addEventListener("click", () => { $("guide").hidden = true; localStorage.setItem(GUIDE, "1"); });
/* ───────── 보안 주의사항 (첫 실행 때 한 번, 이후 사용 안내에서) ───────── */
const SEC_ACK_BASE = "sw.securityAck.v1";
// 공용 폴더 모드로 처음 열면 공용 폴더 주의사항을 다시 한 번 보여 줌
let SEC_ACK = SEC_ACK_BASE;
function openSecurity() {
  const ed = appInfo?.edition || 1;
  document.querySelectorAll("[data-sec-ed]").forEach(el => {
    const n = Number(el.dataset.secEd);
    el.classList.toggle("on", n === ed);
    el.classList.toggle("off", n > ed);
    el.querySelector(".sec-cur")?.remove();
    if (n === ed) el.querySelector("b").insertAdjacentHTML("afterend", ` <span class="sec-cur">지금 쓰는 단계</span>`);
  });
  if (!$("secModal").open) $("secModal").showModal();
  requestAnimationFrame(() => { $("secModal").scrollTop = 0; });
}
$("secOk").addEventListener("click", () => { localStorage.setItem(SEC_ACK, "1"); $("secModal").close(); });
// 확인 버튼으로만 닫히게 (Esc로 건너뛰지 않게 첫 실행 때만)
$("secModal").addEventListener("cancel", (e) => { if (!localStorage.getItem(SEC_ACK)) e.preventDefault(); });
document.addEventListener("click", (e) => { if (e.target.closest("[data-open-sec]")) openSecurity(); });
// 단계 정보를 받은 뒤 첫 실행이면 표시
setTimeout(function waitEdition(tries = 0) {
  if (localStorage.getItem(SEC_ACK) && localStorage.getItem("sw.securityAck.shared.v1")) return;
  if (!appInfo?.editionName && tries < 20) return setTimeout(() => waitEdition(tries + 1), 250);
  if (appInfo?.shared) SEC_ACK = "sw.securityAck.shared.v1";
  if (localStorage.getItem(SEC_ACK)) return;
  openSecurity();
}, 300);

/* ───────── 패치노트 ───────── */
// CHANGELOG.md를 간단히 그려서 보여 줌 (## 날짜, ### 분류, - 목록(들여쓰기 2칸 = 하위), `코드`, **굵게**, > 참고)
const CL_SEEN = "sw.changelogSeen";
function mdInline(t) {
  return esc(t)
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, "$1");
}
function renderChangelog(md) {
  const out = [];
  let depth = 0;
  const closeLists = (to) => { while (depth > to) { out.push("</ul>"); depth--; } };
  for (const raw of md.split(/\r?\n/)) {
    const li = raw.match(/^(\s*)- (.*)$/);
    if (li) {
      const d = Math.floor(li[1].length / 2) + 1;
      while (depth < d) { out.push("<ul>"); depth++; }
      closeLists(d);
      out.push(`<li>${mdInline(li[2])}</li>`);
      continue;
    }
    closeLists(0);
    if (/^# /.test(raw)) continue;
    if (/^## /.test(raw)) out.push(`<h4 class="cl-date">${mdInline(raw.slice(3))}</h4>`);
    else if (/^### /.test(raw)) out.push(`<h5>${mdInline(raw.slice(4))}</h5>`);
    else if (/^> /.test(raw)) out.push(`<p class="cl-note">${mdInline(raw.slice(2))}</p>`);
    else if (/^---\s*$/.test(raw)) out.push("<hr>");
    else if (raw.trim()) out.push(`<p class="muted">${mdInline(raw)}</p>`);
  }
  closeLists(0);
  return out.join("");
}
const latestChangelogDate = (md) => (md.match(/^## (.+)$/m) || [])[1]?.trim() || "";
async function openChangelog() {
  try {
    const md = await fetch("/api/changelog").then(r => { if (!r.ok) throw new Error(); return r.text(); });
    $("clBody").innerHTML = renderChangelog(md);
    localStorage.setItem(CL_SEEN, latestChangelogDate(md));
    $("clDot").hidden = true;
  } catch { $("clBody").innerHTML = `<div class="empty">패치노트를 불러오지 못했습니다.</div>`; }
  $("clModal").showModal();
}
// 새 패치노트가 있으면 사이드바 버튼에 NEW 표시
fetch("/api/changelog").then(r => r.ok ? r.text() : "").then(md => {
  const latest = latestChangelogDate(md);
  if (latest && localStorage.getItem(CL_SEEN) !== latest) $("clDot").hidden = false;
}).catch(() => {});
$("openChangelog").addEventListener("click", openChangelog);
$("clClose").addEventListener("click", () => $("clModal").close());

$("help").addEventListener("click", () => { openSecurity(); });
$("help").addEventListener("click", () => { $("guide").hidden = false; localStorage.removeItem(GUIDE); showTab("issues"); window.scrollTo({ top: 0, behavior: "smooth" }); });

/* ───────── 시작 ───────── */
const fmtDateTime = (v) => {
  if (!v) return "";
  const d = new Date(v);
  if (isNaN(d)) return v;
  const p = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
};
function renderLastCollect(h) {
  const el = $("lastCollect");
  if (!el) return;
  const ok = h?.lastCollectAt ? fmtDateTime(h.lastCollectAt) : "";
  const next = h?.nextCollectAt ? fmtDateTime(h.nextCollectAt).slice(11) : "";
  el.textContent = `마지막 수집\n${ok || "없음"}${next ? `\n다음 수집 ${next}` : ""}`;
  if (h?.pollEveryMin) {
    const every = `${h.pollEveryMin}분`;
    $("health").dataset.tip = `'정상'이면 ${every}마다 KISA 공지를 자동으로 수집하고 있습니다.`;
    $("collect").dataset.tip = `${every} 주기를 기다리지 않고 지금 KISA 공지를 수집합니다.`;
    const ft = $("pollFoot"); if (ft) ft.textContent = `${every} 주기`;
  }
  const failedLater = h?.lastErrorAt && (!h.lastCollectAt || new Date(h.lastErrorAt) > new Date(h.lastCollectAt));
  el.classList.toggle("ok", Boolean(ok) && !failedLater);
  el.classList.toggle("warn", Boolean(failedLater));
  el.dataset.tip = failedLater
    ? `마지막 수집 시도 실패 (${fmtDateTime(h.lastErrorAt)}): ${h.lastError || "알 수 없는 오류"}`
    : "KISA 보안공지를 마지막으로 수집(연결)한 시각입니다.";
}
function scheduleFastPoll() {
  if (fastPollTimer) return;
  fastPollTimer = setTimeout(async () => {
    fastPollTimer = null;
    await health();
    await loadSystems();
    await loadStats();
    if (!$("tab-posts").hidden) loadPosts();
  }, 8000);
}
let healthFails = 0;
function showStopped(on) {
  let el = document.getElementById("stoppedOverlay");
  if (!on) { el?.remove(); return; }
  if (el) return;
  el = document.createElement("div");
  el.id = "stoppedOverlay";
  el.setAttribute("role", "alertdialog");
  el.style.cssText = "position:fixed;inset:0;z-index:9999;background:rgba(15,23,42,.72);display:flex;align-items:center;justify-content:center";
  el.innerHTML = '<div style="background:#fff;border-radius:12px;padding:28px 32px;max-width:420px;text-align:center;box-shadow:0 10px 40px rgba(0,0,0,.3)">' +
    '<div style="font-size:18px;font-weight:700;margin-bottom:8px">Security Watch가 종료되었습니다</div>' +
    '<div style="color:#475569;font-size:14px;line-height:1.6">이 창은 닫아도 됩니다. 프로그램을 다시 실행하면 자동으로 다시 연결됩니다.</div>' +
    '<button type="button" style="margin-top:16px" onclick="window.close()">창 닫기</button></div>';
  document.body.appendChild(el);
}
async function health() {
  try {
    const h = await api("/api/health");
    applyEdition(h);
    if (h.version) $("appVersion").textContent = "v" + h.version;
    // 프로그램을 새 버전으로 바꿔 다시 켜면, 열려 있던 대시보드 창도 새 화면으로 다시 불러옴
    if (h.version && window.__swVersion && window.__swVersion !== h.version) { location.reload(); return; }
    if (h.version) window.__swVersion = h.version;
    $("health").textContent = h.collecting ? "수집 중" : (h.enriching ? "● CVSS 조회 중" : "● 수집 서비스 정상");
    $("health").classList.add("ok");
    renderLastCollect(h);
    if (h.collecting || h.enriching) scheduleFastPoll();
  }
  catch {
    $("health").textContent = "● 연결 오류"; $("health").classList.remove("ok");
    // 연속으로 연결이 안 되면 프로그램이 꺼진 것: 화면에 분명히 알림 (다시 켜지면 자동으로 사라짐)
    if (++healthFails >= 2) showStopped(true);
    return;
  }
  healthFails = 0; showStopped(false);
}
showTab(location.hash.slice(1));
(async () => {
  await health();
  await loadSystems().then(() => Promise.all([loadStats(), loadPosts()])).catch(console.error);
  if ("Notification" in window && Notification.permission === "default") Notification.requestPermission();
  checkNew();
})();
// 서버가 잠시 꺼져 있어도 콘솔에 처리되지 않은 오류가 쌓이지 않게 각각 잡아 둠 (상태 표시는 health()가 담당)
const quiet = (fn) => Promise.resolve().then(fn).catch(() => {});
// 프로그램이 꺼졌는지 10초마다 가볍게 확인 (꺼지면 안내를 띄우고, 다시 켜지면 없앰)
setInterval(() => { fetch("/api/rev", { cache: "no-store" }).then(r => { if (!r.ok) throw 0; if (healthFails) quiet(health); }).catch(() => quiet(health)); }, 10000);
setInterval(() => { quiet(health); quiet(loadSystems); quiet(loadStats); quiet(checkNew); if (!$("tab-posts").hidden) quiet(loadPosts); }, 60000);
// 공용 폴더 모드: 4초마다 데이터 판을 확인해서 다른 팀원이 바꾼 내용을 바로 반영
let sharedWatch = null, sharedRev = "";
function startSharedWatch() {
  if (sharedWatch) return;
  sharedWatch = setInterval(async () => {
    if (document.hidden) return;
    try {
      const { rev } = await api("/api/rev");
      if (!sharedRev) { sharedRev = rev; return; }
      if (rev === sharedRev) return;
      sharedRev = rev;
      await loadSystems();
      quiet(loadStats);
      if (!$("tab-posts").hidden && !document.activeElement?.closest?.("#tab-posts input, #tab-posts select, #tab-posts textarea")) quiet(loadPosts);
    } catch {}
  }, 4000);
}

/* ───────── 드롭다운 메뉴 ───────── */
function closeMenus(except) {
  $$(".menu-pop").forEach(p => { if (p !== except) p.hidden = true; });
}
document.addEventListener("click", (e) => {
  const trigger = e.target.closest("[data-menu]");
  if (trigger) {
    const pop = trigger.parentElement.querySelector(".menu-pop");
    closeMenus(pop);
    pop.hidden = !pop.hidden;
    return;
  }
  // 메뉴 안의 항목을 누르면 실행 후 닫고, 메뉴 밖을 누르면 닫음 (기간 선택 등 입력 칸은 유지)
  if (e.target.closest(".menu-item") || !e.target.closest(".menu-pop")) closeMenus();
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeMenus(); });
