// 사람이 바로 읽을 수 있는 엑셀 현황 파일 (이슈 현황 · 보안공지 · 버전 대장 · 시스템 관리)
// 버튼으로 내려받거나, statusFile.js가 프로그램 폴더의 Security-Watch-현황.xlsx로 자동 저장
import { buildXlsx, ST } from "./xlsx.js";

const VLOG_SRC = { manual: "직접 입력", collect: "자동 수집", agent: "자동 보고", import: "일괄 등록", update: "업데이트 완료", undo: "업데이트 취소" };
const VERDICT = { vulnerable: "취약 (영향 범위)", safe: "해당 없음", unknown: "확인 필요" };
const ACK = { done: "조치 완료", na: "영향 없음" };
const OPEN = new Set(["미확인", "확인 중", "조치 필요"]);

const pad = (n) => String(n).padStart(2, "0");
function localDateTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
const day = (v) => String(v || "").slice(0, 10);

function techState(t) {
  if (t.needsUpdate) return { label: "업데이트 필요", s: ST.bad };
  if (t.posts?.length) return { label: t.patched ? "이미 해결됨 (확인만)" : "공지 확인 필요", s: ST.warn };
  if (!String(t.currentVersion || "").trim()) return { label: "버전 입력 필요", s: ST.warn };
  return { label: "이상 없음", s: ST.good };
}
const sevCell = (sev, score) => {
  if (!sev) return { v: "-", s: ST.muted };
  const text = score != null ? `${sev} (${score})` : sev;
  return { v: text, s: sev === "긴급" || sev === "높음" ? ST.bad : ST.wrap };
};

export function buildStatusWorkbook({ systems, posts, by = "", shared = false }) {
  const now = new Date();
  const techs = systems.flatMap(s => (s.techs || []).map(t => ({ s, t })));
  const issues = techs.filter(({ t }) => t.issue);
  const related = posts.filter(p => p.relevance === "matched");
  const openRelated = related.filter(p => OPEN.has(p.status));
  const updateNeeded = techs.filter(({ t }) => t.needsUpdate).length;

  /* 1. 안내 */
  const guide = {
    name: "안내",
    cols: [22, 90],
    tabSelected: true,
    rows: [
      [{ v: "Security Watch 현황", s: ST.title }],
      [{ v: "만든 시각", s: ST.bold }, localDateTime(now.toISOString())],
      ...(by ? [[{ v: "만든 사람", s: ST.bold }, by + (shared ? " (공용 폴더)" : "")]] : []),
      [],
      [{ v: "한눈에 보기", s: ST.section }, { v: "", s: ST.section }],
      [{ v: "조치가 필요한 기술", s: ST.bold }, { v: `${issues.length}개 (업데이트 필요 ${updateNeeded}개)`, s: issues.length ? ST.bad : ST.good }],
      [{ v: "처리 안 한 관련 공지", s: ST.bold }, { v: `${openRelated.length}건`, s: openRelated.length ? ST.bad : ST.good }],
      [{ v: "등록된 시스템", s: ST.bold }, `${systems.length}개 · 기술 ${techs.length}개`],
      [{ v: "수집된 보안공지", s: ST.bold }, `${posts.length}건 (관련 ${related.length}건)`],
      [],
      [{ v: "시트 안내", s: ST.section }, { v: "", s: ST.section }],
      [{ v: "이슈 현황", s: ST.bold }, "지금 조치가 필요한 시스템과 기술만 모았습니다. 한 줄이 '기술 × 처리 안 한 관련 공지' 하나입니다. 빨간 글씨부터 처리하세요."],
      [{ v: "보안공지", s: ST.bold }, "수집된 KISA 보안공지 전체입니다. 관련 여부, 처리 상태, 누가 언제 바꿨는지가 들어 있습니다. 머리글의 ▼ 필터로 '관련'만 골라 볼 수 있습니다."],
      [{ v: "버전 대장", s: ST.bold }, "모든 시스템의 기술과 현재 버전, 업데이트할 버전을 한 표로 정리했습니다."],
      [{ v: "버전 변경 이력", s: ST.bold }, "버전이 언제, 무엇에서 무엇으로, 어떻게(직접 입력·자동 수집·업데이트 완료) 바뀌었는지 기록입니다."],
      [{ v: "시스템 관리", s: ST.bold }, "시스템별로 등록된 기술, 공지를 찾을 때 쓰는 키워드(별칭), 직접 지정한 목표 버전입니다."],
      [{ v: "공지 처리 기록", s: ST.bold }, "기술별로 공지를 '조치 완료'나 '영향 없음'으로 정리한 기록입니다."],
      [],
      [{ v: "참고", s: ST.section }, { v: "", s: ST.section }],
      [{ v: "업데이트할 버전", s: ST.bold }, "직접 지정한 값이 있으면 그 값, 없으면 처리 안 한 KISA 공지의 해결 버전으로 자동 계산한 값입니다."],
      [{ v: "영향 판정", s: ST.bold }, "취약: 현재 버전이 공지의 영향 범위에 들어감 · 해당 없음: 범위 밖이거나 이미 해결 버전 이상 · 확인 필요: 공지에 버전 정보가 없거나 현재 버전이 없음"],
      [{ v: "조치 기한", s: ST.bold }, "공지 게시일(또는 처음 받은 날)부터 심각도별 기한을 더한 날입니다."],
      [{ v: "프로그램 폴더 안 파일", s: ST.bold }, "config\\systems.json: 시스템·기술·버전 · data\\security-watch.sqlite: 공지와 처리 상태 · data\\backups: 자동 백업 · logs: 실행 기록 (모두 프로그램이 쓰는 파일이라 직접 고치지 마세요)"],
      [{ v: "주의", s: ST.bold }, { v: "사내 보안 정보입니다. 필요한 사람에게만 공유하세요. 이 파일을 고쳐도 프로그램에는 반영되지 않습니다. 프로그램 폴더의 Security-Watch-현황.xlsx는 데이터가 바뀌면 자동으로 새로 고쳐지니, 메모가 필요하면 다른 이름으로 저장해서 쓰세요.", s: ST.warn }]
    ],
    merges: ["A1:B1"]
  };

  /* 2. 이슈 현황 */
  const issueRows = [["시스템", "기술", "조치", "현재 버전", "업데이트할 버전", "관련 공지", "심각도", "영향 판정", "공지 처리 상태", "조치 기한", "공지 게시일", "CVE", "공지 링크"]];
  const sortedIssues = [...issues].sort((a, b) => (b.t.needsUpdate - a.t.needsUpdate) || String(a.t.dueAt || "9").localeCompare(String(b.t.dueAt || "9")));
  const today = day(now.toISOString());
  for (const { s, t } of sortedIssues) {
    const st = techState(t);
    const list = t.posts?.length ? t.posts : [null];
    for (const p of list) {
      const overdue = p?.due && p.due < today;
      issueRows.push([
        { v: s.name, s: ST.bold }, { v: t.name, s: ST.bold }, { v: st.label, s: st.s },
        t.currentVersion || { v: "미입력", s: ST.muted },
        t.effectiveTarget ? { v: t.effectiveTarget, s: ST.bad } : { v: "-", s: ST.muted },
        p ? p.title : { v: "(관련 공지 없음, 직접 지정한 목표 버전)", s: ST.muted },
        p ? sevCell(p.severity, p.severityScore) : "",
        p ? { v: VERDICT[p.impact?.verdict] || "확인 필요", s: p.impact?.verdict === "vulnerable" ? ST.bad : p.impact?.verdict === "safe" ? ST.good : ST.wrap } : "",
        p ? p.status : "",
        p?.due ? { v: p.due + (overdue ? " (지남)" : ""), s: overdue ? ST.bad : ST.wrap } : "",
        p ? day(p.published_at) : "",
        p ? (p.cves || []).join(", ") : "",
        p?.link ? { v: "열기", link: p.link } : ""
      ]);
    }
  }
  if (issueRows.length === 1) issueRows.push([{ v: "조치가 필요한 항목이 없습니다.", s: ST.good }]);

  /* 3. 보안공지 */
  const postRows = [["게시일", "제목", "관련 여부", "관련 기술", "심각도", "처리 상태", "조치일", "상태 바꾼 사람", "바꾼 시각", "CVE", "공지 링크"]];
  for (const p of posts) {
    const rel = p.relevance === "matched";
    const techNames = (p.matched_technologies || []).map(m => typeof m === "string" ? m : (m.name || m.tech || "")).filter(Boolean);
    const open = rel && OPEN.has(p.status);
    postRows.push([
      day(p.published_at), rel ? { v: p.title, s: ST.bold } : p.title,
      rel ? { v: "관련", s: ST.bold } : { v: "무관", s: ST.muted },
      [...new Set(techNames)].join(", "),
      sevCell(p.severity, p.severity_score),
      { v: p.status || "", s: open ? ST.bad : ST.wrap },
      p.action_date || "", p.status_by || "", localDateTime(p.status_at),
      (p.cves || []).length > 8 ? `${p.cves.slice(0, 8).join(", ")} 외 ${p.cves.length - 8}개` : (p.cves || []).join(", "),
      p.link ? { v: "열기", link: p.link } : ""
    ]);
  }

  /* 4. 버전 대장 + 5. 변경 이력 */
  const ledgerRows = [["시스템", "기술", "현재 버전", "업데이트할 버전", "상태", "취약 공지", "처리 안 한 공지", "마지막 변경", "변경 횟수"]];
  const histRows = [["일시", "시스템", "기술", "이전 버전", "바뀐 버전", "어떻게", "바꾼 사람"]];
  const hist = [];
  for (const { s, t } of techs) {
    const log = t.versionLog?.length ? t.versionLog : (t.history || []).map(h => ({ at: h.at, from: h.from, to: h.to, source: "update", user: h.user }));
    const st = techState(t);
    const vuln = (t.posts || []).filter(p => p.impact?.verdict === "vulnerable").length;
    ledgerRows.push([
      { v: s.name, s: ST.bold }, t.name, t.currentVersion || { v: "미입력", s: ST.muted },
      t.effectiveTarget ? { v: t.effectiveTarget, s: ST.bad } : { v: "-", s: ST.muted },
      { v: st.label, s: st.s }, vuln ? { v: vuln, s: ST.bad } : 0, (t.posts || []).length,
      day(log.at(-1)?.at || t.updatedAt), log.length
    ]);
    for (const e of log) hist.push({ e, s, t });
  }
  hist.sort((a, b) => String(b.e.at || "").localeCompare(String(a.e.at || "")));
  for (const { e, s, t } of hist) {
    histRows.push([localDateTime(e.at), s.name, t.name, e.from || "(없음)", { v: e.to || "(없음)", s: ST.bold }, VLOG_SRC[e.source] || e.source || "", e.user || ""]);
  }
  if (histRows.length === 1) histRows.push([{ v: "아직 기록된 버전 변경이 없습니다.", s: ST.muted }]);

  /* 6. 시스템 관리 */
  const sysRows = [["시스템", "기술", "현재 버전", "공지 찾는 키워드(별칭)", "직접 지정한 목표 버전", "공지 링크(직접 입력)", "버전 확인일"]];
  for (const s of systems) {
    if (!(s.techs || []).length) { sysRows.push([{ v: s.name, s: ST.bold }, { v: "(등록된 기술 없음)", s: ST.muted }]); continue; }
    s.techs.forEach((t, i) => sysRows.push([
      i === 0 ? { v: s.name, s: ST.bold } : { v: s.name, s: ST.muted }, { v: t.name, s: ST.bold },
      t.currentVersion || { v: "미입력", s: ST.muted }, (t.aliases || []).join(", "),
      t.targetVersion || "", t.advisoryLink ? { v: t.advisoryLink, link: t.advisoryLink } : "", day(t.updatedAt)
    ]));
  }

  /* 7. 공지 처리 기록 */
  const ackRows = [["처리 일시", "시스템", "기술", "공지", "처리", "처리한 사람"]];
  const acks = [];
  for (const { s, t } of techs) for (const h of t.handled || []) acks.push({ s, t, h });
  acks.sort((a, b) => String(b.h.at || "").localeCompare(String(a.h.at || "")));
  for (const { s, t, h } of acks) {
    ackRows.push([localDateTime(h.at), s.name, t.name, h.link ? { v: h.title, link: h.link } : h.title,
      (ACK[h.status] || h.status || "") + (h.by === "update" ? " (업데이트 완료로 정리)" : ""), h.user || ""]);
  }
  if (ackRows.length === 1) ackRows.push([{ v: "아직 처리 기록이 없습니다.", s: ST.muted }]);

  return buildXlsx([
    guide,
    { name: "이슈 현황", header: true, cols: [18, 20, 14, 14, 16, 48, 11, 14, 11, 13, 11, 22, 8], rows: issueRows },
    { name: "보안공지", header: true, cols: [11, 60, 9, 22, 11, 10, 11, 12, 15, 26, 8], rows: postRows },
    { name: "버전 대장", header: true, cols: [20, 22, 16, 16, 18, 9, 11, 12, 9], rows: ledgerRows },
    { name: "버전 변경 이력", header: true, cols: [16, 20, 22, 16, 16, 14, 12], rows: histRows },
    { name: "시스템 관리", header: true, cols: [20, 22, 16, 30, 18, 30, 12], rows: sysRows },
    { name: "공지 처리 기록", header: true, cols: [16, 20, 22, 60, 11, 12], rows: ackRows }
  ]);
}
