// 바로 낼 수 있는 보고서: 화면 미리보기·PDF 인쇄·Word·메일 문안이 모두 여기서 만든 내용 하나를 같이 씀
// (숫자와 문장이 형식마다 달라지지 않게)
import { classifyItemKind } from "./summary.js";

const p2 = (n) => String(n).padStart(2, "0");
const ymd = (d) => `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
// 날짜만 있는 값은 그대로, 시각이 있는 값은 이 PC 시간대의 날짜로
export function dayOf(v) {
  const s = String(v || "");
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;
  const d = new Date(s);
  return s && !Number.isNaN(d.getTime()) ? ymd(d) : "";
}
const dot = (day) => day ? day.replaceAll("-", ".") : "-";
const md = (day) => day ? `${Number(day.slice(5, 7))}월 ${Number(day.slice(8, 10))}일` : "";

const SEV = { critical: "긴급", high: "높음", medium: "중간", low: "낮음" };
const RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const sevCell = (key, score) => SEV[key]
  ? { v: SEV[key], sub: score != null && score !== "" ? `CVSS ${score}` : "추정", tone: key }
  : { v: "미분류", tone: "muted" };

export const PERIODS = { month: "이번 달", last: "지난달", 7: "최근 7일", 30: "최근 30일", 90: "최근 90일", all: "전체 기간" };
export function periodRange(key, now = new Date()) {
  const y = now.getFullYear(), m = now.getMonth(), today = ymd(now);
  if (key === "last") return { from: ymd(new Date(y, m - 1, 1)), to: ymd(new Date(y, m, 0)) };
  if (key === "all") return { from: "", to: today };
  if (["7", "30", "90"].includes(String(key))) return { from: ymd(new Date(y, m, now.getDate() - Number(key) + 1)), to: today };
  return { from: ymd(new Date(y, m, 1)), to: today };
}

/* ───────── 공지 본문에서 주요 내용 뽑기 ───────── */
const WEAK = [
  [/request\S* smuggling|response splitting/i, "HTTP 요청 변조"],
  [/sql injection/i, "SQL 삽입"], [/cross-site scripting|xss/i, "크로스사이트 스크립팅"], [/request forgery/i, "요청 위조"],
  [/injection|remote code|untrusted control sphere/i, "코드·명령 실행"],
  [/path traversal|external control of file|symbolic link|link following/i, "경로 조작"], [/deserialization/i, "안전하지 않은 역직렬화"],
  [/authentication/i, "인증 우회"], [/authorization|access control|privilege|permission/i, "권한 관리 미흡"],
  [/integer (over|under)flow/i, "정수 오버플로"], [/race condition|synchronization/i, "경쟁 조건"],
  [/out-of-bounds|buffer|use after free|memory|double free|pointer|type confusion|uninitialized/i, "메모리 손상"],
  [/denial of service|resource consumption|infinite loop|uncontrolled|without limits|assertion|recursion/i, "서비스 거부"],
  [/cryptograph|certificate|signature|hard-coded/i, "암호·인증서 검증 미흡"], [/information|exposure|sensitive/i, "정보 노출"],
  [/input validation|exceptional conditions/i, "입력값 검증 미흡"]
];
export function noticeGist(post) {
  const text = String(post?.content || "");
  const known = [], other = [];
  for (const m of text.matchAll(/발생하는\s+([^\n]+?)\s*취약점/g)) {
    const raw = m[1].trim();
    const label = WEAK.find(([re]) => re.test(raw))?.[1];
    if (label ? !known.includes(label) : raw.length <= 60 && !other.includes(raw)) (label ? known : other).push(label || raw);
  }
  // 우리말로 옮긴 유형을 먼저 쓰고, 하나도 없을 때만 원문 표기를 씀
  const names = known.length ? known : other;
  if (names.length) return `${names.slice(0, 3).join(", ")}${names.length > 3 || (known.length && other.length) ? " 등" : ""} 취약점 해결`;
  const first = text.match(/□\s*개요\s*\n\s*o\s*([^\n]+)/)?.[1] || "";
  return first.replace(/\s*(\[\d+\]\s*)+$/, "").trim().slice(0, 120);
}

/* ───────── 보고서 만들기 ───────── */
const KIND_ORDER = { update: 0, check: 1, nover: 2 };
// 이미 해결 버전을 쓰거나 모든 공지가 영향 범위 밖이면 '공지 확인만 남은 항목' (이슈 현황의 '확인만'과 같은 기준)
function kindOf(t) {
  const k = classifyItemKind(t);
  if (k === "check" && t.posts?.length && t.posts.every(p => p.impact?.verdict === "safe")) return "patched";
  return k;
}
const clip = (v, n) => String(v ?? "").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "").trim().slice(0, n);

export function buildReport({ systems = [], posts = [], deleted = [], certs = null, options = {}, now = new Date() }) {
  const o = {
    period: PERIODS[options.period] ? String(options.period) : "month",
    system: String(options.system || ""),
    full: options.detail === "full",
    author: clip(options.author, 60), org: clip(options.org, 80)
  };
  const picked = o.system ? systems.filter(s => s.id === o.system) : systems;
  if (o.system && !picked.length) throw new Error("시스템을 찾을 수 없습니다. 보고서 화면을 다시 열어 주세요.");
  const scope = o.system && picked.length ? picked[0].name : "전체 시스템";
  const { from, to } = periodRange(o.period, now);
  const inPeriod = (day) => !!day && day >= from && day <= to;
  const periodText = from ? `${dot(from)} ~ ${dot(to)}` : `${dot(to)}까지 전체`;
  const postById = new Map(posts.map(p => [p.id, p]));
  const techs = picked.flatMap(s => (s.techs || []).map(t => ({ s, t })));

  /* 조치가 필요한 항목 */
  const pending = [];
  let confirmOnly = 0;
  for (const { s, t } of techs) {
    if (!t.issue) continue;
    const kind = kindOf(t);
    if (kind === "patched") { confirmOnly++; continue; }
    const ps = t.posts || [];
    // 업데이트할 버전을 정한 공지가 있으면 그 공지를 근거로
    const lead = ps.find(p => p.id === t.autoTargetPost && t.targetSource === "auto") || ps[0] || null;
    pending.push({ s, t, kind, lead, more: Math.max(0, ps.length - 1) });
  }
  pending.sort((a, b) => (RANK[b.t.maxSeverity] || 0) - (RANK[a.t.maxSeverity] || 0)
    || (b.t.maxSeverityScore ?? -1) - (a.t.maxSeverityScore ?? -1)
    || KIND_ORDER[a.kind] - KIND_ORDER[b.kind] || a.s.name.localeCompare(b.s.name, "ko"));
  const urgent = pending.filter(x => RANK[x.t.maxSeverity] >= 3).length;

  /* 기간 안에 완료한 업데이트 */
  const done = [];
  for (const { s, t } of techs) for (const h of t.history || []) {
    const day = dayOf(h.at);
    if (inPeriod(day)) done.push({ day, system: s.name, sid: s.id, tech: t.name, from: h.from, to: h.to, notices: h.acked || [] });
  }
  // 지운 기술에서 했던 업데이트도 한 일이므로 남김 (되돌린 것은 뺌)
  if (!o.system) for (const d of deleted) (d.versionLog || []).forEach((e, i, all) => {
    const day = dayOf(e.at);
    if (e.source === "update" && all[i + 1]?.source !== "undo" && inPeriod(day)) done.push({ day, system: d.system, sid: "", tech: `${d.tech} (삭제됨)`, from: e.from, to: e.to, notices: e.notices || [] });
  });
  done.sort((a, b) => b.day.localeCompare(a.day) || a.system.localeCompare(b.system, "ko"));

  /* 기간 안에 버전 변경 없이 검토를 마친 공지 (조치 완료 · 영향 없음) */
  const reviewed = new Map();
  for (const { s, t } of techs) for (const [id, a] of Object.entries(t.acks || {})) {
    const day = dayOf(a.at);
    if (a.by === "update" || !inPeriod(day)) continue;
    const key = `${id}|${a.status}`;
    const r = reviewed.get(key) || { id, day, status: a.status, targets: [] };
    if (day > r.day) r.day = day;
    r.targets.push(`${s.name} ${t.name}`);
    reviewed.set(key, r);
  }
  const reviews = [...reviewed.values()].sort((a, b) => b.day.localeCompare(a.day));

  // 인증서는 시스템과 연결돼 있지 않으므로 전체 보고서에만 (한 시스템 보고서에 다른 사이트가 섞이지 않게)
  const certItems = Array.isArray(certs) && !o.system ? certs : null;
  const certSoon = certItems ? certItems.filter(c => c.daysLeft != null && c.daysLeft <= 30) : [];

  /* 요약 문장 */
  const top = pending[0];
  const stepOf = (x) => x.kind === "update" ? `${x.t.currentVersion || "버전 미입력"} → ${x.t.effectiveTarget}` : x.kind === "nover" ? "현재 버전 확인 필요" : "영향 확인 필요";
  const lines = [];
  lines.push(!techs.length ? "등록된 기술이 없습니다."
    : pending.length
      ? `${o.system ? `${scope}의` : `시스템 ${picked.length}개,`} 기술 ${techs.length}개 가운데 ${pending.length}건에 조치가 필요합니다.${urgent ? ` ${urgent === pending.length ? "모두" : `이 중 ${urgent}건은`} 심각도 긴급·높음입니다.` : ""}`
      : `${o.system ? `${scope}의` : `시스템 ${picked.length}개,`} 기술 ${techs.length}개를 점검한 결과 조치가 필요한 항목이 없습니다.`);
  if (top) lines.push(`가장 먼저 처리할 항목은 ${top.s.name}의 ${top.t.name}(${stepOf(top)})입니다.`);
  const did = [done.length && `업데이트 ${done.length}건을 완료`, reviews.length && `보안공지 ${reviews.length}건의 검토를 완료`].filter(Boolean);
  lines.push(did.length ? `보고 기간에 ${did.join("하고 ")}했습니다.` : "보고 기간에 완료한 업데이트는 없습니다.");
  if (certSoon.length) lines.push(`SSL 인증서 ${certSoon.length}개는 만료되었거나 30일 안에 만료됩니다.`);
  const autoSummary = lines.join(" ");

  /* 표 */
  const cap = o.full ? Infinity : 10;
  const cut = (rows, unit = "건") => ({ rows: rows.slice(0, cap), note: rows.length > cap ? `외 ${rows.length - cap}${unit}은 상세 보고서에 있습니다.` : "" });
  const postRef = (id) => { const p = postById.get(id); return p ? { v: p.title, link: p.link || "" } : null; };
  const sections = [];
  const add = (title, columns, rows, { empty = "", note = "", unit } = {}) => {
    const c = cut(rows, unit);
    sections.push({ title: `${sections.length + 1}. ${title}`, columns, rows: c.rows, empty, note: [c.note, note].filter(Boolean).join(" ") });
  };

  add("조치가 필요한 항목", [
    { label: "심각도", w: 11 }, { label: "시스템", w: 19 }, { label: "기술", w: 17 }, { label: "현재 버전", w: 13 }, { label: "해야 할 조치", w: 16 }, { label: "관련 KISA 공지", w: 24 }
  ], pending.map(({ s, t, kind, lead, more }) => [
    sevCell(t.maxSeverity, t.maxSeverityScore), s.name, { v: t.name, bold: true }, t.currentVersion || { v: "미입력", tone: "muted" },
    kind === "update" ? { v: t.effectiveTarget, bold: true, sub: "버전으로 업데이트" } : { v: kind === "nover" ? "현재 버전 확인" : "영향 여부 확인" },
    lead ? { v: lead.title, link: lead.link || "", sub: `${dot(dayOf(lead.published_at))}${more ? ` · 외 ${more}건` : ""}` } : { v: "직접 지정한 버전", tone: "muted" }
  ]), {
    empty: "조치가 필요한 항목이 없습니다.",
    note: confirmOnly ? `이미 해결 버전을 쓰거나 영향 범위 밖이어서 공지 확인만 남은 ${confirmOnly}건은 제외했습니다.` : ""
  });

  add("완료한 업데이트", [
    { label: "완료일", w: 13 }, { label: "시스템", w: 21 }, { label: "기술", w: 19 }, { label: "이전 버전", w: 13 }, { label: "바뀐 버전", w: 13 }, { label: "해결한 공지", w: 21 }
  ], done.map(d => {
    const ref = d.notices.map(postRef).filter(Boolean);
    return [dot(d.day), d.system, { v: d.tech, bold: true }, d.from || "-", { v: d.to, bold: true },
      ref.length ? { ...ref[0], sub: ref.length > 1 ? `외 ${ref.length - 1}건` : "" } : "-"];
  }), { empty: "보고 기간에 완료한 업데이트가 없습니다." });

  if (certItems) {
    const st = { expired: ["만료됨", "critical"], danger: ["갱신 필요", "high"], warn: ["곧 만료", "medium"], ok: ["정상", "good"], unknown: ["확인 안 됨", "muted"] };
    add("SSL 인증서", [{ label: "사이트", w: 27 }, { label: "주소", w: 33 }, { label: "만료일", w: 15 }, { label: "남은 기간", w: 12 }, { label: "상태", w: 13 }],
      certItems.map(c => [{ v: c.name || c.host, bold: true }, c.port && c.port !== 443 ? `${c.host}:${c.port}` : c.host, dot(dayOf(c.validTo)),
        c.daysLeft == null ? "-" : c.daysLeft < 0 ? `${-c.daysLeft}일 지남` : `${c.daysLeft}일`,
        { v: (st[c.level] || st.unknown)[0], tone: (st[c.level] || st.unknown)[1] }]), { empty: "등록한 인증서가 없습니다.", unit: "개" });
  }

  if (o.full) {
    if (!o.system) add("시스템별 현황", [{ label: "시스템", w: 36 }, { label: "관리 기술", w: 13 }, { label: "조치 필요", w: 13 }, { label: "긴급·높음", w: 13 }, { label: "기간 내 완료", w: 13 }, { label: "상태", w: 12 }],
      picked.map(s => {
        const mine = pending.filter(x => x.s.id === s.id), hot = mine.filter(x => RANK[x.t.maxSeverity] >= 3).length;
        return [{ v: s.name, bold: true }, `${(s.techs || []).length}개`, mine.length ? `${mine.length}건` : "-", hot ? `${hot}건` : "-",
          done.filter(d => d.sid === s.id).length ? `${done.filter(d => d.sid === s.id).length}건` : "-",
          !(s.techs || []).length ? { v: "기술 없음", tone: "muted" } : hot ? { v: "우선 조치", tone: "high" } : mine.length ? { v: "조치 필요", tone: "medium" } : s.techs.some(t => t.nameCheck) ? { v: "이름 확인 필요", tone: "muted" } : s.techs.some(t => t.noNotice) ? { v: "이슈 없음", tone: "muted" } : { v: "이상 없음", tone: "good" }];
      }), { empty: "등록된 시스템이 없습니다." });
    if (reviews.length) add("검토를 마친 보안공지", [{ label: "처리일", w: 13 }, { label: "보안공지", w: 39 }, { label: "대상", w: 34 }, { label: "결과", w: 14 }],
      reviews.map(r => [dot(r.day), postRef(r.id) || "(삭제된 공지)", r.targets.join(", "), r.status === "na" ? { v: "영향 없음", tone: "muted" } : { v: "조치 완료", tone: "good" }]));
    const byPost = new Map();
    for (const x of pending) for (const p of x.t.posts || []) {
      if (p.impact?.verdict === "safe") continue;
      const e = byPost.get(p.id) || { p, targets: [] };
      e.targets.push(`${x.s.name} ${x.t.name}`); byPost.set(p.id, e);
    }
    const rel = [...byPost.values()].sort((a, b) => (RANK[b.p.severity] || 0) - (RANK[a.p.severity] || 0) || String(b.p.published_at).localeCompare(String(a.p.published_at)));
    if (rel.length) add("관련 보안공지 내용", [{ label: "심각도", w: 11 }, { label: "보안공지", w: 29 }, { label: "주요 내용", w: 34 }, { label: "대상", w: 26 }],
      rel.map(({ p, targets }) => {
        const all = postById.get(p.id)?.cves || p.cves || [];
        return [sevCell(p.severity, p.severityScore), { v: p.title, link: p.link || "", sub: dot(dayOf(p.published_at)) },
          { v: noticeGist(postById.get(p.id)) || "공지 원문 확인", sub: all.length ? `${all.slice(0, 3).join(", ")}${all.length > 3 ? ` 외 ${all.length - 3}건` : ""}` : "" }, targets.join(", ")];
      }));
  }

  const title = clip(options.title, 120) || "보안 업데이트 조치 현황 보고";
  const summary = clip(options.summary, 3000) || autoSummary;
  const opinion = clip(options.opinion, 5000);
  const today = ymd(now);
  return {
    title, date: today, range: { from, to, text: periodText },
    meta: [["보고 기간", periodText], ["대상", scope], ["작성일", dot(today)], ...(o.org || o.author ? [["작성자", [o.org, o.author].filter(Boolean).join(" ")]] : [])],
    autoSummary, summary, opinion, opinionTitle: `${sections.length + 1}. 의견 및 향후 계획`,
    kpis: [
      { label: "조치 필요", value: pending.length, unit: "건", tone: pending.length ? "high" : "good" },
      { label: "긴급 · 높음", value: urgent, unit: "건", tone: urgent ? "critical" : "good" },
      { label: "완료한 업데이트", value: done.length, unit: "건", tone: "" },
      { label: "관리 중인 기술", value: techs.length, unit: "개", tone: "" }
    ],
    sections,
    mail: buildMail({ o, title, scope, today, pending, done, certSoon, postById, stepOf, opinion })
  };
}

/* ───────── 메일 문안 ───────── */
// 줄: { t: 글자, lv: 들여쓰기 단계, b: 굵게, link } · 빈 줄은 { t: "" }
function buildMail({ o, title, scope, today, pending, done, certSoon, postById, stepOf, opinion }) {
  const L = [], put = (t, lv = 0, extra = {}) => L.push({ t, lv, ...extra });
  const who = [o.org, o.author].filter(Boolean).join(" ");
  put("안녕하십니까.");
  if (who) put(`${who}입니다.`);
  put("");
  put(`KISA 보호나라에 게시된 보안 업데이트 권고와 관련하여 ${o.system ? scope : "운영 환경"}의 적용 대상과 조치 현황을 정리하였습니다.`);
  put("");
  // 같은 공지에 해당하는 시스템은 한 항목으로 묶음
  const groups = new Map();
  for (const x of pending) {
    const key = x.lead?.id || "";
    if (!groups.has(key)) groups.set(key, { lead: x.lead, items: [] });
    groups.get(key).items.push(x);
  }
  const all = [...groups.values()].sort((a, b) => !a.lead - !b.lead);
  const shown = o.full ? all : all.slice(0, 10);
  let n = 0;
  const refs = [];
  for (const { lead, items } of shown) {
    put(`${++n}. ${lead ? lead.title : "그 밖의 업데이트 대상"}`, 0, { b: true });
    if (lead) {
      const full = postById.get(lead.id), gist = noticeGist(full);
      put(`- 공지일: ${dot(dayOf(lead.published_at))}`);
      // 보고서 표와 같은 값: 이 대상에 걸린 공지 가운데 가장 높은 심각도
      const m = items[0].t, sub = [m.maxSeverityScore != null ? `CVSS ${m.maxSeverityScore}` : "추정", m.maxSeverity !== lead.severity || m.maxSeverityScore !== lead.severityScore ? "관련 공지 중 최고" : ""].filter(Boolean).join(", ");
      put(`- 심각도: ${SEV[m.maxSeverity] ? `${SEV[m.maxSeverity]} (${sub})` : "미분류"}`);
      if (gist) put(`- 주요 내용: ${gist}`);
      if (lead.link) refs.push(lead);
    }
    put("- 점검 대상:");
    for (const x of items) put(`- ${x.s.name}: ${x.t.name} ${x.kind === "update" ? `${stepOf(x)} 업데이트 필요` : `${x.t.currentVersion ? `${x.t.currentVersion}, ` : ""}${stepOf(x)}`}`, 1);
    put("");
  }
  if (all.length > shown.length) { put(`이 밖에 ${all.slice(shown.length).reduce((k, g) => k + g.items.length, 0)}건이 더 있습니다.`); put(""); }
  if (!pending.length) { put("현재 조치가 필요한 항목은 없습니다."); put(""); }
  put(`${++n}. 최근 보안 업데이트 조치 현황`, 0, { b: true });
  const doneShown = o.full ? done : done.slice(0, 10);
  for (const d of doneShown) put(`- ${d.system} ${d.tech}: ${d.from || "?"} → ${d.to} 업데이트 완료 (${md(d.day)})`);
  if (done.length > doneShown.length) put(`- 외 ${done.length - doneShown.length}건`);
  if (!done.length) put("- 보고 기간에 완료한 업데이트가 없습니다.");
  put("");
  if (certSoon.length) {
    put(`${++n}. SSL 인증서 만료 예정`, 0, { b: true });
    for (const c of certSoon) put(`- ${c.name || c.host}: ${dot(dayOf(c.validTo))} (${c.daysLeft < 0 ? "만료됨" : `${c.daysLeft}일 남음`})`);
    put("");
  }
  if (opinion) { put(`${++n}. 의견 및 향후 계획`, 0, { b: true }); for (const l of opinion.split(/\r?\n/)) put(l); put(""); }
  if (refs.length) {
    put("참고 자료", 0, { b: true });
    for (const p of refs) put(`- KISA ${p.title}`, 0, { link: p.link });
    put("");
  }
  put("이상입니다.");
  put("감사합니다.");
  if (o.author) put(`${o.author} 드림`);
  return { subject: `[보안] ${title} (${dot(today)})`, lines: L };
}
