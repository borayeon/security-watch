const $ = (id) => document.getElementById(id);
const $$ = (sel) => [...document.querySelectorAll(sel)];
const esc = (v = "") => String(v).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const safeUrl = (u) => /^https?:\/\//i.test(u || "") ? u : "";
const fmtDate = (v) => { if (!v) return ""; const d = /^\d{4}-\d{2}-\d{2}$/.test(v) ? new Date(v + "T00:00:00") : new Date(v); return isNaN(d) ? v : d.toLocaleDateString("ko-KR"); };
const todayStr = () => { const d = new Date(), p = n => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`; };
const toDateVal = (v) => { if (!v) return ""; if (/^\d{4}-\d{2}-\d{2}$/.test(v)) return v; const d = new Date(v); if (isNaN(d)) return ""; const p = n => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`; };
const enc = encodeURIComponent;
const STATUSES = ["미확인", "확인 중", "조치 필요", "조치 완료", "영향 없음"];
const needs = (t) => !!(t.targetVersion || "").trim() && t.targetVersion.trim() !== (t.currentVersion || "").trim();

let data = [];      // 서버 상태 (이슈 포함)
let edit = [];      // 시스템 탭 편집본
let dirty = false;
let lastDataJson = "";
let uidSeq = 0;
const open = new Set();

const SEEN = "sw-seen-posts";
const NEW_IDS = "sw-new-ids";
const loadJson = (k, fb) => { try { const v = JSON.parse(localStorage.getItem(k)); return v ?? fb; } catch { return fb; } };
const getNewIds = () => new Set(loadJson(NEW_IDS, []));
function setNewIds(set) { localStorage.setItem(NEW_IDS, JSON.stringify([...set])); }
function clearNewId(id) { const s = getNewIds(); if (s.delete(id)) setNewIds(s); }

async function api(url, options = {}) {
  const r = await fetch(url, { headers: { "Content-Type": "application/json" }, ...options });
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || r.statusText);
  return d;
}

/* ───────── 탭 ───────── */
function showTab(name) {
  if (!["issues", "systems", "posts"].includes(name)) name = "issues";
  $$(".tab").forEach(s => s.hidden = s.id !== `tab-${name}`);
  $$("[data-tab]").forEach(b => b.classList.toggle("active", b.dataset.tab === name));
  history.replaceState(null, "", `#${name}`);
}
$$("[data-tab]").forEach(b => b.addEventListener("click", () => showTab(b.dataset.tab)));
window.addEventListener("hashchange", () => showTab(location.hash.slice(1)));

/* ───────── 데이터 ───────── */
function applyServerSystems(next, { forceRender = false } = {}) {
  const nextJson = JSON.stringify(next);
  const changed = nextJson !== lastDataJson;
  lastDataJson = nextJson;
  data = next;
  if (!dirty && (changed || forceRender)) { edit = structuredClone(data); renderSystems(); }
  if (changed || forceRender) renderIssues();
}
async function loadSystems() {
  applyServerSystems(await api("/api/systems"));
}
async function loadStats() {
  const s = await api("/api/stats");
  $("postBadge").textContent = s.pending || "";
}
function setDirty(v) {
  dirty = v;
  $("saveSys").textContent = v ? "저장 (변경됨)" : "저장";
  $("saveSys").classList.toggle("pulse", v);
}
async function saveAll(silent = false) {
  const saved = await api("/api/systems", { method: "PUT", body: JSON.stringify(edit) });
  setDirty(false);
  applyServerSystems(saved, { forceRender: true });
  loadPosts(); loadStats();
  if (!silent) note("저장했습니다.");
}

/* ───────── 이슈 탭 ───────── */
function statusSelect(p) {
  return `<span class="post-ctrl"><input type="date" class="act-date" data-post-date="${esc(p.id)}" value="${esc(toDateVal(p.action_date))}" data-tip="조치 일자 (조치 완료·영향 없음 선택 시 오늘 날짜가 자동 기록되며 직접 수정 가능)"><select data-post="${esc(p.id)}" data-tip="공지 처리 상태. '조치 완료' 또는 '영향 없음'으로 바꾸면 이슈에서 빠집니다.">${STATUSES.map(s => `<option ${p.status === s ? "selected" : ""}>${s}</option>`).join("")}</select></span>`;
}
function renderIssues() {
  const techs = data.flatMap(s => s.techs);
  const issueSys = data.filter(s => s.issueCount);
  const unread = new Set(techs.flatMap(t => t.posts.filter(p => p.status === "미확인").map(p => p.id)));
  $("stSys").textContent = issueSys.length;
  $("stUpd").textContent = techs.filter(t => t.needsUpdate).length;
  $("stPost").textContent = unread.size;
  $("stTech").textContent = techs.length;
  const issueCount = techs.filter(t => t.issue).length;
  $("issueBadge").textContent = issueCount || "";

  if (!data.length) {
    $("issues").innerHTML = `<div class="empty">등록된 시스템이 없습니다.<br><a href="#systems" data-goto="systems">시스템 탭</a>에서 시스템과 기술을 먼저 등록하세요.</div>`;
    return;
  }
  const newIds = getNewIds();
  renderNewBanner(newIds);
  const ok = data.filter(s => !s.issueCount).map(s => esc(s.name));
  $("issues").innerHTML = (issueSys.length ? issueSys.map(s => `
    <article class="card">
      <div class="card-head">
        <h3><a href="#systems" data-open="${esc(s.id)}" data-tip="시스템 탭에서 이 시스템 열기">${esc(s.name)}</a></h3>
        <span class="badge warn">이슈 ${s.issueCount}</span>
      </div>
      ${s.techs.filter(t => t.issue).map(t => `
        <div class="issue">
          <div class="issue-main">
            <strong>${esc(t.name)}</strong>
            <span class="ver" data-tip="현재 버전 → 업데이트할 버전">${esc(t.currentVersion || "버전 미입력")}${t.needsUpdate ? ` → <b>${esc(t.targetVersion)}</b>` : ""}</span>
            ${t.needsUpdate ? `<span class="badge warn">업데이트 필요</span>` : ""}
            ${t.posts.length ? `<span class="badge info" data-tip="처리되지 않은 관련 KISA 공지 수">관련 공지 ${t.posts.length}</span>` : ""}
            <span class="spacer"></span>
            ${t.needsUpdate ? `<button class="done" data-done="${esc(s.id)}|${esc(t.id)}" data-tip="실제 업데이트를 마친 뒤 누르세요. 현재 버전이 업데이트 버전으로 바뀌고 이력이 남습니다.">업데이트 완료</button>` : ""}
          </div>
          ${t.posts.map(p => {
            const isNew = newIds.has(p.id);
            const stBadge = isNew
              ? `<span class="badge new">NEW</span>`
              : p.status === "미확인"
                ? `<span class="badge unread">미확인</span>`
                : `<span class="badge prog">${esc(p.status)}</span>`;
            return `<div class="issue-post ${isNew ? "is-new" : ""}">
              <div class="issue-post-top">
                ${stBadge}
                <a href="${esc(safeUrl(p.link) || "#")}" target="_blank" rel="noopener" data-tip="KISA 원문 열기">${esc(p.title)}</a>
                <span class="muted">${esc(fmtDate(p.published_at))}</span>
                ${statusSelect(p)}
              </div>
              ${(p.cves?.length || p.versionHints?.length) ? `<div class="issue-hints">
                ${(p.cves || []).map(c => `<span class="badge cve">${esc(c)}</span>`).join("")}
                ${(p.versionHints || []).map(h => `<span class="hint">${esc(h)}</span>`).join("")}
              </div>` : ""}
            </div>`;
          }).join("")}
        </div>`).join("")}
    </article>`).join("")
    : `<div class="empty good">✓ 현재 조치가 필요한 시스템이 없습니다.</div>`)
    + (ok.length ? `<p class="muted ok-line">이상 없음: ${ok.join(" · ")}</p>` : "");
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
          <a href="${esc(safeUrl(p.link) || "#")}" target="_blank" rel="noopener">${esc(p.title)}</a>
          <div class="new-targets">영향 대상: <b>${esc(targets.join(" · "))}</b></div>
          ${(p.cves?.length || p.versionHints?.length) ? `<div class="issue-hints">
            ${(p.cves || []).map(c => `<span class="badge cve">${esc(c)}</span>`).join("")}
            ${(p.versionHints || []).map(h => `<span class="hint">${esc(h)}</span>`).join("")}
          </div>` : ""}
        </div>
        <div class="new-btns">
          <button type="button" class="small" data-ack="${esc(p.id)}|확인 중" data-tip="신규 알림을 끄고 '기존 진행 중(확인 중)'으로 옮깁니다.">확인 중으로 이동</button>
          <button type="button" class="secondary small" data-ack="${esc(p.id)}|영향 없음" data-tip="우리 환경에 영향 없음으로 처리하고 오늘 조치 일자를 기록합니다.">영향 없음</button>
          <button type="button" class="ghost small" data-ack-only="${esc(p.id)}" data-tip="상태는 그대로 두고 NEW 표시만 끕니다.">NEW 해제</button>
        </div>
      </div>`).join("")}`;
}

/* ───────── 시스템 탭 ───────── */
function renderSystems() {
  if (!edit.length) {
    $("systems").innerHTML = `<div class="empty">아직 시스템이 없습니다. <b>+ 시스템 추가</b>로 시작하세요.<br><span class="muted">예: 클라우드 운영 서버, 내부 운영 서버, 개발 PC</span></div>`;
    return;
  }
  const postCount = new Map(data.flatMap(s => s.techs).map(t => [t.id, t.posts.length]));
  const isIssue = (t) => needs(t) || (postCount.get(t.id) || 0) > 0;
  $("systems").innerHTML = edit.map((s, si) => {
    const cnt = s.techs.filter(isIssue).length;
    const isOpen = open.has(s.id);
    return `<article class="card sys ${isOpen ? "open" : ""}">
      <button class="sys-head" data-toggle="${esc(s.id)}" data-tip="클릭해서 펼치기 / 접기">
        <span class="arrow">▸</span><strong>${esc(s.name || "(이름 없음)")}</strong>
        <span class="muted">기술 ${s.techs.length}개</span>
        ${cnt ? `<span class="badge warn">이슈 ${cnt}</span>` : `<span class="badge good">정상</span>`}
      </button>
      ${isOpen ? `<div class="sys-body">
        <div class="sys-name">
          <label>시스템 이름</label>
          <input data-s="${si}" data-f="name" value="${esc(s.name)}" placeholder="예: 클라우드 운영 서버" data-tip="시스템(서버/클라우드/장비) 이름">
          <span class="spacer"></span>
          <button class="ghost danger" data-delsys="${si}" data-tip="이 시스템과 하위 기술을 모두 삭제합니다. (저장 시 반영)">시스템 삭제</button>
        </div>
        <div class="trow thead">
          <span data-tip="소프트웨어/제품 이름. 이 이름으로 KISA 공지를 검색합니다.">기술</span>
          <span data-tip="같은 제품의 다른 표기 (쉼표로 구분). 예: postgres">검색 키워드</span>
          <span data-tip="지금 사용 중인 버전">현재 버전</span>
          <span data-tip="KISA 권고에 따라 올려야 할 버전. 입력하면 이슈로 표시됩니다.">업데이트할 버전</span>
          <span data-tip="마지막 업데이트 조치 일자. 직접 수정 후 저장할 수 있습니다.">조치 일자</span>
          <span data-tip="근거 KISA 공지 주소 (보고서 참고 자료에 사용)">KISA 링크</span>
          <span></span>
        </div>
        ${s.techs.map((t, ti) => `
          <div class="trow ${isIssue(t) ? "issue-row" : ""}">
            <input data-s="${si}" data-t="${ti}" data-f="name" value="${esc(t.name)}" autocomplete="off" placeholder="예: PostgreSQL (입력 시 KISA 추천)">
            <input data-s="${si}" data-t="${ti}" data-f="aliases" value="${esc((t.aliases || []).join(", "))}" placeholder="예: postgres">
            <input data-s="${si}" data-t="${ti}" data-f="currentVersion" value="${esc(t.currentVersion)}" placeholder="현재">
            <input data-s="${si}" data-t="${ti}" data-f="targetVersion" value="${esc(t.targetVersion)}" placeholder="업데이트">
            <input type="date" data-s="${si}" data-t="${ti}" data-f="updatedAt" value="${esc(toDateVal(t.updatedAt))}" data-tip="최근 조치 일자 (수정 후 저장)">
            <input data-s="${si}" data-t="${ti}" data-f="advisoryLink" value="${esc(t.advisoryLink)}" placeholder="https://www.boho.or.kr/...">
            <span class="row-actions">
              <button class="done small" data-done="${esc(s.id)}|${esc(t.id)}" ${needs(t) ? "" : "disabled"} data-tip="업데이트를 마쳤으면 누르세요. 현재 버전이 갱신됩니다. (업데이트할 버전이 있어야 활성화)">완료</button>
              ${edit.length > 1 ? `<select data-move="${si}|${ti}" data-tip="다른 시스템으로 이동"><option value="">이동</option>${edit.map((o, oi) => oi === si ? "" : `<option value="${oi}">${esc(o.name)}</option>`).join("")}</select>` : ""}
              <button class="ghost danger small" data-deltech="${si}|${ti}" data-tip="이 기술 삭제 (저장 시 반영)">삭제</button>
            </span>
          </div>`).join("")}
        <button class="secondary small" data-addtech="${si}" data-tip="이 시스템에 기술을 추가합니다.">+ 기술 추가</button>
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
  setDirty(true);
  if (isTech && (f === "currentVersion" || f === "targetVersion")) {
    const row = el.closest(".trow");
    row.querySelector("[data-done]").disabled = !needs(obj);
    row.classList.toggle("issue-row", needs(obj));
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
function complete(sid, tid) {
  const list = dirty ? edit : data;
  const t = list.find(s => s.id === sid)?.techs.find(x => x.id === tid);
  if (!t) {
    if (dirty) alert("시스템 탭에 저장되지 않은 변경사항이 있어 해당 기술을 찾을 수 없습니다. 먼저 변경사항을 저장하거나 확인해 주세요.");
    return;
  }
  if (!needs(t)) {
    alert("업데이트할 버전이 없거나 현재 버전과 같습니다.");
    return;
  }
  pendingDone = { sid, tid, name: t.name };
  $("doneInfo").textContent = `${t.name}: ${t.currentVersion || "-"} → ${t.targetVersion}`;
  $("doneDate").value = todayStr();
  $("doneModal").showModal();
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
    if (dirty) await saveAll(true);
    const updated = await api(`/api/systems/${enc(sid)}/techs/${enc(tid)}/complete`, {
      method: "POST", body: JSON.stringify({ actionDate })
    });
    setDirty(false);
    applyServerSystems(updated, { forceRender: true });
    loadStats(); loadPosts();
    note(`${name} 업데이트 완료 (${actionDate})`);
  } catch (err) { alert("처리 실패: " + err.message); }
});

document.addEventListener("click", async (e) => {
  const el = e.target.closest("button, a");
  if (!el) return;
  const d = el.dataset;
  if (el.id === "ackAllNew") {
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
    if (t.name && !confirm(`'${t.name}' 기술을 삭제할까요? (저장해야 반영됩니다)`)) return;
    edit[si].techs.splice(ti, 1); setDirty(true); renderSystems();
  }
  else if (d.delsys) {
    const s = edit[Number(d.delsys)];
    if (!confirm(`'${s.name}' 시스템과 하위 기술 ${s.techs.length}개를 삭제할까요? (저장해야 반영됩니다)`)) return;
    edit.splice(Number(d.delsys), 1); setDirty(true); renderSystems();
  }
});

document.addEventListener("change", async (e) => {
  const el = e.target;
  if (el.dataset.move !== undefined && el.value !== "") {
    const [si, ti] = el.dataset.move.split("|").map(Number);
    const [t] = edit[si].techs.splice(ti, 1);
    const to = edit[Number(el.value)];
    to.techs.push(t); open.add(to.id);
    setDirty(true); renderSystems();
    note(`'${t.name}'을(를) '${to.name}'(으)로 옮겼습니다. 저장을 눌러 주세요.`);
  }
  if (el.dataset.post) {
    try {
      clearNewId(el.dataset.post);
      const r = await api(`/api/posts/${enc(el.dataset.post)}/status`, { method: "PATCH", body: JSON.stringify({ status: el.value }) });
      const dateInput = el.closest(".post-ctrl")?.querySelector("[data-post-date]");
      if (dateInput && r.action_date !== undefined) dateInput.value = toDateVal(r.action_date);
      await Promise.all([loadSystems(), loadStats()]);
      if (!$("tab-posts").hidden) loadPosts();
    } catch (err) { alert("상태 변경 실패: " + err.message); }
  }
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
$("saveSys").addEventListener("click", async () => {
  try { await saveAll(); } catch (err) { alert("저장 실패: " + err.message); }
});
window.addEventListener("beforeunload", (e) => { if (dirty) { e.preventDefault(); e.returnValue = ""; } });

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
  const row = sugInput.closest(".trow");
  if (!tech || !row) return;

  tech.name = it.name;
  sugInput.value = it.name;
  if (!tech.aliases?.length && it.aliases?.length) {
    tech.aliases = [...it.aliases];
    row.querySelector('[data-f="aliases"]').value = it.aliases.join(", ");
  }
  if (!tech.advisoryLink && it.advisoryLink) {
    tech.advisoryLink = it.advisoryLink;
    row.querySelector('[data-f="advisoryLink"]').value = it.advisoryLink;
  }
  setDirty(true);
  hideSuggest();
  note(`'${it.name}' KISA 추천을 적용했습니다.${it.latestFixed ? ` (권고: ${it.latestFixed})` : ""}`);
}

document.addEventListener("focusin", (e) => {
  const el = e.target;
  if (el.matches?.('input[data-s][data-t][data-f="name"]')) openSuggest(el);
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
  }
});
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
  finally { b.disabled = false; b.textContent = "KISA 추천 갱신"; }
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
      updatedAt: ""
    });
    added++;
  });
  open.add(targetSys.id);
  setDirty(true);
  renderSystems();
  $("importModal").close();
  note(`'${targetSys.name}'에 ${added}개 기술을 채웠습니다. 확인 후 '저장'을 눌러 주세요.`);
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
      advisoryLink: safeUrl(link) ? link : ""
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
  note(`CSV 불러오기: 시스템 ${addedSys}개 추가, 기술 ${addedTech}개 추가 · ${updatedTech}개 수정${skipped ? `, ${skipped}행 건너뜀` : ""}. 확인 후 '저장'을 눌러 주세요.`);
});

/* ───────── 보고서 설정 · 복사 · 내보내기 ───────── */
const DEFAULT_TEMPLATE = `안녕하십니까
[작성자명] 연구원입니다.
KISA 보호나라에 게시된 보안 업데이트 권고와 관련하여 운영 환경의 적용 대상 및 보안 조치 진행 현황을 정리하였습니다.
1. Microsoft 정기 보안 업데이트 권고
공지일: 2026.00.00.
주요 내용: Microsoft 제품의 보안 취약점 개선
주요 영향: 권한 상승, 원격 코드 실행, 서비스 거부 등
주요 점검 대상:
클라우드 운영 서버: Windows Server 2022
내부 운영 서버: Windows Server 2019
조치 사항: 정기점검 간 OS 보안 업데이트 진행
2. 기타 보안 업데이트 조치 현황
GPU 드라이버 (워크스테이션): 550.54 -> 551.86 업데이트 완료
PostgreSQL 내부 테스트 DB: 보안 업데이트 완료
PostgreSQL 운영 DB: 업데이트 미적용 (추후 정기 점검 간 업데이트)
참고 자료
[KISA Microsoft 정기 보안 업데이트 권고](https://www.boho.or.kr/kr/bbs/list.do?bbsId=B0000133&menuNo=205020)
[KISA PostgreSQL 보안 업데이트 권고](https://www.boho.or.kr/kr/bbs/list.do?bbsId=B0000133&menuNo=205020)
이상입니다.
[작성자명] 드림`;

const AUTHOR_KEY = "sw-author";
const TPL_KEY = "sw-template";
const getAuthor = () => ($("authorName")?.value || localStorage.getItem(AUTHOR_KEY) || "").trim();
const getTemplate = () => {
  const raw = $("tplBox")?.value || localStorage.getItem(TPL_KEY) || DEFAULT_TEMPLATE;
  const author = getAuthor();
  return author ? raw.replaceAll("[작성자명]", author) : raw;
};

$("authorName").value = localStorage.getItem(AUTHOR_KEY) || "";
$("tplBox").value = localStorage.getItem(TPL_KEY) || DEFAULT_TEMPLATE;
$("toggleCfg").addEventListener("click", () => { $("reportCfg").hidden = !$("reportCfg").hidden; });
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
    pLines.push(`- 시스템: ${system} / 기술: ${t.name} / 현재 버전: ${t.currentVersion || "미확인"} / 업데이트할 버전: ${t.needsUpdate ? t.targetVersion : "미정"}${t.advisoryLink ? ` / KISA 링크: ${t.advisoryLink}` : ""}`);
    for (const p of t.posts) {
      const cves = p.cves?.length ? `, CVE: ${p.cves.join(", ")}` : "";
      const hints = p.versionHints?.length ? `, 권고 버전: ${p.versionHints.join("; ")}` : "";
      const act = p.action_date ? `, 조치일: ${fmtDate(p.action_date)}` : "";
      pLines.push(`    · 관련 KISA 공지: ${p.title} (공지일: ${fmtDate(p.published_at) || "확인 필요"}, 상태: ${p.status}${act}${cves}${hints}) ${p.link || ""}`);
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
- 업데이트할 버전이 남은 항목은 "업데이트 미적용 (추후 정기 점검 간 업데이트)" 등으로, 완료 항목은 "A -> B 업데이트 완료"로 표기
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
      lines.push(`- **버전**: ${t.currentVersion || "미확인"}${t.needsUpdate ? ` → **${t.targetVersion}**` : ""}`);
      if (t.advisoryLink) lines.push(`- **참고 링크**: ${t.advisoryLink}`);
      for (const p of t.posts) {
        const act = p.action_date ? `, 조치일: ${fmtDate(p.action_date)}` : "";
        lines.push(`- **관련 공지**: [${p.title}](${p.link || "#"}) (${fmtDate(p.published_at) || "-"}, 상태: ${p.status}${act})`);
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

$("expCsv").addEventListener("click", () => {
  const days = periodDays();
  const { pending, done } = collectReportItems(days);
  // CSV 수식 인젝션 방지: =, +, -, @, 탭, CR로 시작하는 값은 앞에 '를 붙여 문자열로 취급
  const q = (v) => {
    let s = String(v ?? "");
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
  };
  const rows = [["구분", "시스템", "기술", "현재/변경전버전", "목표/변경후버전", "일시", "상태", "관련KISA공지", "CVE", "KISA링크"]];
  for (const { system, tech: t } of pending) {
    const cves = [...new Set(t.posts.flatMap(p => p.cves || []))].join("; ");
    const titles = t.posts.map(p => p.title).join(" / ");
    const link = t.advisoryLink || t.posts[0]?.link || "";
    const status = t.needsUpdate ? "업데이트 필요" : (t.posts[0]?.status || "공지 확인");
    rows.push(["조치필요", system, t.name, t.currentVersion || "", t.targetVersion || "", "", status, titles, cves, link]);
  }
  for (const { system, tech: t, history: h } of done) {
    rows.push(["완료이력", system, t.name, h.from || "", h.to, fmtDate(h.at), "업데이트 완료", "", "", t.advisoryLink || ""]);
  }
  const csv = "\uFEFF" + rows.map(r => r.map(q).join(",")).join("\r\n");
  downloadFile(`security-history-${isoDay()}.csv`, csv, "text/csv;charset=utf-8");
  note("CSV 파일을 다운로드했습니다.");
});

/* ───────── 보안공지 탭 ───────── */
function highlight(text, terms) {
  const raw = String(text ?? "");
  const cleanTerms = [...new Set(terms.map(t => String(t || "").trim()).filter(Boolean))]
    .sort((a, b) => b.length - a.length);
  if (!cleanTerms.length) return esc(raw);
  const re = new RegExp(cleanTerms.map(t => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "gi");
  let out = "";
  let last = 0;
  for (const m of raw.matchAll(re)) {
    if (m.index > last) out += esc(raw.slice(last, m.index));
    out += `<mark>${esc(m[0])}</mark>`;
    last = m.index + m[0].length;
  }
  if (last < raw.length) out += esc(raw.slice(last));
  return out;
}
let postsSeq = 0;
async function loadPosts() {
  const seq = ++postsSeq;
  const q = $("search").value.trim();
  const terms = q.split(/\s+/).filter(Boolean).slice(0, 8);
  // 검색어가 있으면 '관련 공지' 필터와 상관없이 전체 공지에서 찾음
  const rel = q ? "all" : $("relevance").value;
  const params = new URLSearchParams({ q, relevance: rel, status: $("status").value });
  const openDetails = new Set([...document.querySelectorAll("#posts details[open]")].map(d => d.dataset.pid));
  let posts;
  try { posts = await api("/api/posts?" + params); }
  catch (err) { $("posts").innerHTML = `<div class="empty">공지를 불러오지 못했습니다: ${esc(err.message)}</div>`; return; }
  if (seq !== postsSeq) return; // 더 최근 검색이 있으면 이전 응답은 버림
  $("postCount").textContent = q
    ? `'${q}' 검색 결과 ${posts.length}건 (전체 공지에서 검색)`
    : `${posts.length}건`;
  const newIds = getNewIds();
  $("posts").innerHTML = posts.length ? posts.map(p => {
    const isNew = newIds.has(p.id);
    return `<article class="post ${isNew ? "is-new" : ""}">
      <div>
        <h3>${isNew ? `<span class="badge new">NEW</span> ` : ""}<a href="${esc(safeUrl(p.link) || "#")}" target="_blank" rel="noopener" data-tip="KISA 원문 열기">${highlight(p.title, terms)}</a></h3>
        <div class="meta"><span>${esc(fmtDate(p.published_at) || "게시일 미확인")}</span>
          ${(p.matched_technologies || []).map(t => `<span class="chip" data-tip="일치한 등록 기술 · 사용 시스템: ${esc(t.environment || "-")}">${esc(t.name)}${t.version ? ` · ${esc(t.version)}` : ""}</span>`).join("")}
          ${(p.cves || []).slice(0, 4).map(c => `<span class="badge cve">${highlight(c, terms)}</span>`).join("")}
          ${(p.cves?.length || 0) > 4 ? `<span class="muted">+${p.cves.length - 4} CVE</span>` : ""}
        </div>
        ${(p.content || p.extracted_versions?.length) ? `<details class="post-detail" data-pid="${esc(p.id)}"${openDetails.has(p.id) ? " open" : ""}><summary>상세 본문 및 권고 버전 보기</summary>
          ${p.extracted_versions?.length ? `<div class="ver-list">${p.extracted_versions.slice(0, 8).map(v => `<span>${esc([v.cve, v.product, v.affected, v.fixed ? "→ " + v.fixed : ""].filter(Boolean).join(" | "))}</span>`).join("")}</div>` : ""}
          ${p.content ? `<pre>${highlight(p.content.slice(0, 1500), terms)}${p.content.length > 1500 ? "\n..." : ""}</pre>` : ""}
        </details>` : ""}
      </div>
      ${statusSelect(p)}
    </article>`;
  }).join("") : `<div class="empty">${q ? `'${esc(q)}'에 해당하는 공지가 없습니다.<br><span class="muted">다른 단어로 검색하거나 상태 필터를 '모든 상태'로 바꿔 보세요.</span>` : "조건에 맞는 공지가 없습니다."}</div>`;
}
let searchTimer;
$("search").addEventListener("input", () => { clearTimeout(searchTimer); searchTimer = setTimeout(loadPosts, 250); });
$("relevance").addEventListener("change", loadPosts);
$("status").addEventListener("change", loadPosts);

$("collect").addEventListener("click", async () => {
  const b = $("collect");
  b.disabled = true; b.textContent = "수집 중...";
  try {
    const r = await api("/api/collect", { method: "POST" });
    note(r.skipped ? "이미 수집 중입니다." : `수집 완료 · 신규 ${r.inserted}건 / 관련 ${r.matched}건 / 메일 ${r.notified}건`);
    await Promise.all([loadSystems(), loadStats(), loadPosts()]);
    checkNew();
  } catch (err) { alert("수집 실패: " + err.message); }
  finally { b.disabled = false; b.textContent = "지금 수집"; }
});

/* ───────── 알림 (우하단) ───────── */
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
async function checkNew() {
  try {
    const posts = await api("/api/posts?relevance=matched");
    const stored = loadSeen();
    const seen = new Set(stored || []);
    const newIds = getNewIds();
    let added = false;
    if (stored) {
      const fresh = posts.filter(p => !seen.has(p.id));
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
  const posts = await api("/api/posts?relevance=matched");
  const target = posts.find(p => p.status !== "조치 완료" && p.status !== "영향 없음") || posts[0];
  if (!target) return note("관련 공지가 아직 없습니다. '알림 테스트'를 사용하세요.");
  const seen = new Set(loadJson(SEEN, []) || []);
  seen.delete(target.id);
  localStorage.setItem(SEEN, JSON.stringify([...seen]));
  checkNew();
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
  el.textContent = `마지막 수집: ${ok || "없음"}`;
  const failedLater = h?.lastErrorAt && (!h.lastCollectAt || new Date(h.lastErrorAt) > new Date(h.lastCollectAt));
  el.classList.toggle("ok", Boolean(ok) && !failedLater);
  el.classList.toggle("warn", Boolean(failedLater));
  el.dataset.tip = failedLater
    ? `마지막 수집 시도 실패 (${fmtDateTime(h.lastErrorAt)}): ${h.lastError || "알 수 없는 오류"}`
    : "KISA 보안공지를 마지막으로 수집(연결)한 시각입니다.";
}
async function health() {
  try {
    const h = await api("/api/health");
    $("health").textContent = h.collecting ? "수집 중" : "● 수집 서비스 정상"; $("health").classList.add("ok");
    renderLastCollect(h);
  }
  catch { $("health").textContent = "● 연결 오류"; $("health").classList.remove("ok"); }
}
showTab(location.hash.slice(1));
(async () => {
  await health();
  await Promise.all([loadSystems(), loadStats(), loadPosts()]).catch(console.error);
  if ("Notification" in window && Notification.permission === "default") Notification.requestPermission();
  checkNew();
})();
setInterval(() => { health(); loadSystems(); loadStats(); checkNew(); if (!$("tab-posts").hidden) loadPosts(); }, 60000);
