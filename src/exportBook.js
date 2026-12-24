// 사람이 바로 읽을 수 있는 엑셀 현황 파일: 핵심만 (조치할 것 · 버전 대장 · 업데이트 기록)
// 공지 전체 목록·처리 기록 같은 자세한 내용은 대시보드에서 봄
// 버튼으로 내려받거나, statusFile.js가 프로그램 폴더의 Security-Watch-현황.xlsx로 자동 저장
import { buildXlsx, ST } from "./xlsx.js";

const pad = (n) => String(n).padStart(2, "0");
function localDateTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
const day = (v) => String(v || "").slice(0, 10);
const muted = (v) => ({ v, s: ST.muted });
const HOW = { manual: "직접 입력", collect: "자동 확인", agent: "자동 보고", import: "일괄 등록", update: "업데이트 완료", undo: "업데이트 취소" };

export function buildStatusWorkbook({ systems, posts = [], deleted = [] }) {
  const titleOf = new Map(posts.map(p => [p.id, p]));
  const now = new Date(), today = day(localDateTime(now.toISOString()));
  const techs = systems.flatMap(s => (s.techs || []).map(t => ({ s, t })));
  const footer = () => [[], [muted(`기준 ${localDateTime(now.toISOString())} · 자세한 공지와 처리는 Security Watch 대시보드에서`)]];

  /* 1. 조치할 것: 업데이트가 필요하거나 처리 안 한 관련 공지가 있는 기술만 */
  const todo = [["시스템", "기술", "현재 버전", "업데이트할 버전", "심각도", "관련 공지"]];
  const SEV = { critical: ["긴급", 4], high: ["높음", 3], medium: ["중간", 2], low: ["낮음", 1] };
  const issues = techs.filter(({ t }) => t.issue)
    .sort((a, b) => (b.t.needsUpdate - a.t.needsUpdate) || ((SEV[b.t.maxSeverity] || [0, 0])[1] - (SEV[a.t.maxSeverity] || [0, 0])[1]) || ((b.t.maxSeverityScore ?? -1) - (a.t.maxSeverityScore ?? -1)));
  for (const { s, t } of issues) {
    const posts = t.posts || [];
    const first = posts[0];
    const sev = SEV[t.maxSeverity];
    const title = first ? first.title + (posts.length > 1 ? ` 외 ${posts.length - 1}건` : "") : "";
    todo.push([
      { v: s.name, s: ST.bold }, { v: t.name, s: ST.bold },
      t.currentVersion || muted("미입력"),
      t.needsUpdate && t.effectiveTarget ? { v: t.effectiveTarget, s: ST.bad } : muted("공지 확인만"),
      sev ? { v: sev[0] + (t.maxSeverityScore != null ? ` (${t.maxSeverityScore})` : ""), s: sev[1] >= 3 ? ST.bad : ST.wrap } : muted("미분류"),
      first?.link ? { v: title, link: first.link } : (title || muted("직접 지정한 목표 버전"))
    ]);
  }
  if (todo.length === 1) todo.push([{ v: "조치할 항목이 없습니다.", s: ST.good }]);

  /* 2. 버전 대장 + 3. 업데이트 기록 */
  const ledger = [["시스템", "기술", "현재 버전", "상태", "마지막 변경"]];
  const hist = [];
  for (const { s, t } of techs) {
    const log = t.versionLog?.length ? t.versionLog : (t.history || []).map(h => ({ at: h.at, from: h.from, to: h.to, user: h.user }));
    const state = t.needsUpdate ? { v: `업데이트 필요 → ${t.effectiveTarget || "?"}`, s: ST.bad }
      : !String(t.currentVersion || "").trim() ? { v: "버전 입력 필요", s: ST.warn }
      : t.posts?.length ? { v: "공지 확인 필요", s: ST.warn } : t.nameCheck ? { v: "이름 확인 필요", s: ST.warn } : t.noNotice ? muted("KISA 공지 없음") : { v: "최신", s: ST.good };
    ledger.push([{ v: s.name, s: ST.bold }, t.name, t.currentVersion || muted("미입력"), state, day(localDateTime(log.at(-1)?.at || t.updatedAt))]);
    for (const e of log) if (e.to !== e.from) hist.push({ e, sys: s.name, tech: t.name, t });
  }
  for (const d of deleted) for (const e of d.versionLog || []) if (e.to !== e.from) hist.push({ e, sys: d.system, tech: `${d.tech} (삭제됨)`, t: {} });
  hist.sort((a, b) => String(b.e.at || "").localeCompare(String(a.e.at || "")));
  const histRows = [["일시", "시스템", "기술", "이전 버전", "바뀐 버전", "어떻게", "관련 공지", "바꾼 사람"]];
  for (const { e, sys, tech, t } of hist) {
    // 업데이트 완료로 정리한 공지 (예전 기록은 업데이트 이력에서 찾음)
    const ids = e.notices || (e.source === "update" ? (t.history || []).find(h => h.to === e.to)?.acked : null) || [];
    const ps = ids.map(id => titleOf.get(id)).filter(Boolean);
    const notice = ps.length ? (ps[0].link ? { v: ps[0].title + (ps.length > 1 ? ` 외 ${ps.length - 1}건` : ""), link: ps[0].link } : ps[0].title) : "";
    histRows.push([localDateTime(e.at), sys, tech, e.from || muted("(없음)"), { v: e.to || "(없음)", s: ST.bold }, HOW[e.source] || "", notice, e.user || ""]);
  }
  if (histRows.length === 1) histRows.push([muted("아직 기록된 버전 변경이 없습니다.")]);

  // 맨 아래 '기준 시각' 줄은 표 너비만큼 합쳐서 한 줄로
  const sheet = (name, cols, rows, extra = {}) => {
    const all = [...rows, ...footer()], last = String.fromCharCode(64 + cols.length);
    return { name, header: true, cols, rows: all, filterRows: rows.length, merges: [`A${all.length}:${last}${all.length}`], ...extra };
  };
  return buildXlsx([
    sheet("조치할 것", [22, 24, 16, 20, 14, 60], todo, { tabSelected: true }),
    sheet("버전 대장", [22, 24, 18, 30, 15], ledger),
    sheet("업데이트 기록", [17, 22, 24, 16, 16, 13, 50, 14], histRows)
  ]);
}
