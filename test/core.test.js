import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sw-unit-"));
process.env.SECURITY_WATCH_HOME = tmpDir;
process.env.DB_FILE = path.join(tmpDir, "data", "test.sqlite");
process.env.SYSTEMS_FILE = path.join(tmpDir, "config", "systems.json");
process.env.CATALOG_FILE = path.join(tmpDir, "data", "kisa-catalog.json");

const { writeFileAtomic } = await import("../src/paths.js");
const { decodeEntities, parseKisaHtml } = await import("../src/kisaParser.js");
const { techMatches, matchTechnologies } = await import("../src/matcher.js");
const { initDb, insertPost, listPosts, recomputeMatches } = await import("../src/db.js");
const { saveSystems, completeUpdate, getSystems } = await import("../src/systems.js");
const { parseSystemText, getTechCatalog } = await import("../src/catalog.js");

test.after(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("writeFileAtomic writes and overwrites without leaving temp files", () => {
  const target = path.join(tmpDir, "atomic", "data.json");
  writeFileAtomic(target, '{"v":1}', "utf8");
  writeFileAtomic(target, '{"v":2}', "utf8");
  assert.equal(fs.readFileSync(target, "utf8"), '{"v":2}');
  assert.deepEqual(fs.readdirSync(path.dirname(target)), ["data.json"]);
});

test("decodeEntities decodes standard HTML entities", () => {
  assert.equal(decodeEntities("A &amp; B &lt;tag&gt; &quot;hi&quot; &#39;x&#39;"), 'A & B <tag> "hi" \'x\'');
});

test("parseKisaHtml extracts content, CVEs, and version table", () => {
  const html = `
    <div class="content_html">
      <p>Node.js 보안 업데이트 권고 (CVE-2026-12345)</p>
      <table>
        <tr><th>제품명</th><th>영향 버전</th><th>해결 버전</th></tr>
        <tr><td>Node.js</td><td>22.13.0</td><td>22.14.0</td></tr>
      </table>
    </div>`;
  const parsed = parseKisaHtml(html);
  assert.match(parsed.content, /Node\.js 보안 업데이트 권고/);
  assert.deepEqual(parsed.cves, ["CVE-2026-12345"]);
  assert.equal(parsed.versions.length, 1);
  assert.deepEqual(parsed.versions[0], {
    cve: "", product: "Node.js", affected: "22.13.0", fixed: "22.14.0"
  });
});

test("지난 공지: 게시판 목록 파싱과 CVE별로 반복되는 버전 표 정리", async () => {
  const { parseKisaList } = await import("../src/kisaParser.js");
  const list = parseKisaList(`<table><tbody>
    <tr><td>공지</td><td class="sbj"><a href="/kr/bbs/view.do?bbsId=B0000133&amp;nttId=73325">최근 침해사고 급증에 따른 기업 보안점검 권고</a></td><td>17,870</td><td></td><td>2026-12-14</td></tr>
    <tr><td>2679</td><td class="sbj"><a href="/kr/bbs/view.do?searchCnd=&amp;bbsId=B0000133&amp;nttId=72310"> PostgreSQL 제품 보안 업데이트 권고 </a></td><td>18,454</td><td></td><td>2026-11-17</td></tr>
  </tbody></table>`);
  assert.deepEqual(list, [
    { nttId: "73325", title: "최근 침해사고 급증에 따른 기업 보안점검 권고", date: "2026-12-14", pinned: true },
    { nttId: "72310", title: "PostgreSQL 제품 보안 업데이트 권고", date: "2026-11-17", pinned: false }
  ]);
  const rows = ["CVE-2026-6460", "CVE-2026-116317"].flatMap(c => [["18", "18.7"], ["16", "16.16"]].map(([b, f]) =>
    `<tr><td>${c}</td><td>PostgreSQL</td><td>${b} 이상 ${f} 미만</td><td>${f} 이상</td></tr>`)).join("");
  const parsed = parseKisaHtml(`<div class="content_html"><table><tr><th>취약점</th><th>제품명</th><th>영향받는 버전</th><th>해결 버전</th></tr>${rows}</table></div>`);
  assert.deepEqual(parsed.versions.map(v => v.fixed), ["18.7 이상", "16.16 이상"]);
  const { autoTargetVersion } = await import("../src/versions.js");
  const post = { id: "pg", extracted_versions: parsed.versions };
  assert.equal(autoTargetVersion({ name: "PostgreSQL", currentVersion: "16.4" }, [post]).ver, "16.16");
  // 공지가 여러 건이면 모두 해결되는 버전 (16.5 공지 + 16.16 공지 → 16.16)
  const older = { id: "pg-old", extracted_versions: [{ product: "PostgreSQL", fixed: "16.5" }] };
  assert.equal(autoTargetVersion({ name: "PostgreSQL", currentVersion: "16.4" }, [older, post]).ver, "16.16");
  assert.equal(autoTargetVersion({ name: "PostgreSQL", currentVersion: "16.5" }, [older, post]).ver, "16.16");
});

test("techMatches respects ASCII word boundaries", () => {
  const tech = { name: "Node.js", aliases: ["node"] };
  assert.equal(techMatches("New Node vulnerability found", tech), true);
  assert.equal(techMatches("Anode cathode battery", tech), false);
});

test("db listPosts limit=0 returns all rows and recomputeMatches updates version after completeUpdate", async () => {
  await initDb();
  saveSystems([{
    id: "sys-1",
    name: "운영 서버",
    techs: [{
      id: "t-1",
      name: "Node.js",
      aliases: ["node"],
      currentVersion: "22.13.0",
      targetVersion: "22.14.0"
    }]
  }]);

  insertPost({
    id: "p1", title: "Node.js 보안 업데이트 권고", link: "https://www.boho.or.kr/1",
    publishedAt: "2026-12-10", content: "Node.js 취약점",
    matches: matchTechnologies("Node.js 보안 업데이트 권고", "Node.js 취약점"),
    cves: [], extractedVersions: []
  });
  insertPost({
    id: "p2", title: "기타 공지", link: "https://www.boho.or.kr/2",
    publishedAt: "2026-12-11", content: "관련 없음",
    matches: [], cves: [], extractedVersions: []
  });

  assert.equal(listPosts({ limit: 1 }).length, 1);
  assert.equal(listPosts({ limit: 0 }).length, 2);

  completeUpdate("sys-1", "t-1", "2026-12-13");
  recomputeMatches((title, content) => matchTechnologies(title, content, getSystems()));
  const updated = listPosts({ relevance: "matched" });
  assert.equal(updated[0].matched_technologies[0].version, "22.14.0");
});

test("catalog parseSystemText and getTechCatalog work cleanly", () => {
  const res = parseSystemText("시스템: 테스트 서버\n- Nginx 1.26.0\n- PostgreSQL 16.4");
  assert.equal(res.systemName, "테스트 서버");
  assert.equal(res.items.length, 2);
  const cat = getTechCatalog("node");
  assert.ok(cat.items.some(i => i.name.toLowerCase().includes("node")));
});

test("frontend highlight does not corrupt HTML entities or <mark> tags", () => {
  const appSrc = fs.readFileSync(path.resolve("public/app.js"), "utf8");
  const escMatch = appSrc.match(/const esc = [^\n]+/);
  const hlMatch = appSrc.match(/function highlight\([^)]*\) \{[\s\S]*?\n\}/);
  assert.ok(escMatch && hlMatch);
  const ctx = vm.createContext({});
  vm.runInContext(`${escMatch[0]}\n${hlMatch[0]}`, ctx);

  assert.equal(ctx.highlight("A & B", ["amp"]), "A &amp; B");
  assert.equal(ctx.highlight("test mark", ["test", "mark"]), "<mark>test</mark> <mark>mark</mark>");
  assert.equal(ctx.highlight("<script>alert(1)</script>", ["script"]), "&lt;<mark>script</mark>&gt;alert(1)&lt;/<mark>script</mark>&gt;");
  // 등록 키워드는 파란 강조, 영문은 단어 경계로만 (nginxplus 는 제외)
  assert.equal(ctx.highlight("Nginx와 nginxplus", [], ["nginx"]), '<mark class="kw">Nginx</mark>와 nginxplus');
  assert.equal(ctx.highlight("PostgreSQL 16 취약점", ["취약점"], ["postgresql"]), '<mark class="kw">PostgreSQL</mark> 16 <mark>취약점</mark>');
});

test("severity: CVSS 점수 구간, KISA 본문 점수, 키워드 추정", async () => {
  const { levelFromScore, extractCvssFromText, estimateFromKeywords, computeSeverity } = await import("../src/severity.js");
  assert.equal(levelFromScore(9.8), "critical");
  assert.equal(levelFromScore(9.0), "critical");
  assert.equal(levelFromScore(7.5), "high");
  assert.equal(levelFromScore(4.0), "medium");
  assert.equal(levelFromScore(2.1), "low");
  assert.equal(levelFromScore(null), "");

  assert.equal(extractCvssFromText("CVSS v3.1 점수: 8.8"), 8.8);
  assert.equal(extractCvssFromText("CVSS v3.1 기준"), 0);
  assert.equal(extractCvssFromText("CVSS 5.0 ... CVSS 9.1"), 9.1);

  assert.equal(estimateFromKeywords("원격 코드 실행 취약점")?.key, "high");
  assert.equal(estimateFromKeywords("서비스 거부 취약점")?.key, "medium");
  assert.equal(estimateFromKeywords("일반 안내"), null);

  const scores = new Map([["CVE-2026-0001", { score: 9.8, version: "3.1" }], ["CVE-2026-0002", { score: 5.3, version: "3.1" }]]);
  const nvd = computeSeverity({ title: "x", content: "원격 코드 실행", cves: ["CVE-2026-0002", "CVE-2026-0001"] }, scores);
  assert.equal(nvd.severity, "critical");
  assert.equal(nvd.source, "nvd");
  const kw = computeSeverity({ title: "x", content: "권한 상승 취약점", cves: [] });
  assert.deepEqual([kw.severity, kw.source], ["high", "keyword"]);
});

test("severity: NVD 응답 파싱과 조회 결과 캐시 후 공지 심각도 반영", async () => {
  const { pickCvss, enrichCveScores } = await import("../src/severity.js");
  assert.deepEqual(
    pickCvss({ vulnerabilities: [{ cve: { metrics: { cvssMetricV31: [
      { type: "Secondary", cvssData: { baseScore: 7.5, vectorString: "S" } },
      { type: "Primary", cvssData: { baseScore: 9.8, vectorString: "P" } }
    ] } } }] }),
    { score: 9.8, version: "3.1", vector: "P" }
  );
  assert.equal(pickCvss({ vulnerabilities: [] }), null);

  insertPost({
    id: "p-sev", title: "Node.js 보안 업데이트 권고", link: "https://www.boho.or.kr/3",
    publishedAt: "2026-12-12", content: "Node.js 취약점", matches: [], cves: ["CVE-2026-1111"], extractedVersions: []
  });
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(url);
    return { ok: true, status: 200, json: async () => ({ vulnerabilities: [{ cve: { metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: 8.1, vectorString: "V" } }] } } }] }) };
  };
  const r = await enrichCveScores({ fetchImpl, delayMs: 0 });
  assert.equal(r.fetched, 1);
  assert.ok(calls[0].startsWith("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-1111"));
  const row = listPosts({ limit: 0 }).find(p => p.id === "p-sev");
  assert.equal(row.severity, "high");
  assert.equal(row.severity_score, 8.1);
  assert.equal(listPosts({ severity: "high", limit: 0 }).some(p => p.id === "p-sev"), true);

  // 이미 캐시된 CVE는 다시 조회하지 않음
  const again = await enrichCveScores({ fetchImpl, delayMs: 0 });
  assert.equal(again.fetched, 0);
  assert.equal(calls.length, 1);
});

test("versions: 업데이트할 버전 자동 계산 (같은 계열의 가장 낮은 해결 버전)", async () => {
  const { autoTargetVersion, versionsIn, compareVersions } = await import("../src/versions.js");
  assert.deepEqual(versionsIn("17.2, 16.6, 15.10 이상 (CVE-2026-1234)"), ["17.2", "16.6", "15.10"]);
  assert.equal(compareVersions("1.26.10", "1.26.9"), 1);
  assert.equal(compareVersions("16.5", "16.5.0"), 0);
  const pg = { name: "PostgreSQL", aliases: [], currentVersion: "16.4" };
  const posts = [
    { id: "a", extracted_versions: [
      { product: "PostgreSQL", affected: "17.0 ~ 17.1", fixed: "17.2" },
      { product: "PostgreSQL", affected: "16.0 ~ 16.5", fixed: "16.6" },
      { product: "MySQL", affected: "8.0", fixed: "16.9" }
    ] },
    { id: "b", extracted_versions: [{ product: "postgres", fixed: "16.5" }] }
  ];
  // a는 16.6, b는 16.5가 필요 → 둘 다 해결하려면 16.6
  assert.deepEqual(autoTargetVersion(pg, posts), { ver: "16.6", post: "a" });
  assert.deepEqual(autoTargetVersion({ ...pg, currentVersion: "16.6" }, posts).patched, true);
  assert.equal(autoTargetVersion({ ...pg, currentVersion: "" }, posts).ver, "17.2");
  assert.equal(autoTargetVersion(pg, [{ id: "c", extracted_versions: [] }]), null);
  const ngx = [{ id: "n", extracted_versions: [{ product: "nginx", fixed: "1.26.3" }, { product: "nginx", fixed: "1.27.4" }] }];
  assert.equal(autoTargetVersion({ name: "nginx", currentVersion: "1.26.0" }, ngx).ver, "1.26.3");
  assert.equal(autoTargetVersion({ name: "nginx", currentVersion: "1.26.3" }, ngx).patched, true);
  assert.equal(autoTargetVersion({ name: "nginx", currentVersion: "1.25.5" }, ngx).ver, "1.26.3");
  // 연도 표기 버전(2022)과 빌드 번호(14393.9784, 9600.22123 등 4자리 포함)는 비교하지 않음
  const win = [{ id: "w", extracted_versions: [
    { product: "Windows Server 2012 R2", fixed: "9600.22123" },
    { product: "Windows Server 2016", fixed: "14393.9784" },
    { product: "Windows Server 2022", fixed: "20348.3207" }
  ] }];
  assert.equal(autoTargetVersion({ name: "Windows Server", currentVersion: "2022" }, win), null);
  // 같은 세대 빌드 번호끼리는 정상 비교, 다른 세대 빌드는 제외
  assert.equal(autoTargetVersion({ name: "Windows Server", currentVersion: "20348.3100" }, win)?.ver, "20348.3207");
  // 메이저 자릿수가 1자리 → 2자리로 올라가는 정상 버전 업그레이드는 허용
  const pg9 = [{ id: "p9", extracted_versions: [{ product: "PostgreSQL", fixed: "10.1" }] }];
  assert.equal(autoTargetVersion({ name: "PostgreSQL", currentVersion: "9.6" }, pg9)?.ver, "10.1");
  // 자동 키워드: 이름만 입력해도 postgres 표기 공지와 일치
  assert.equal(techMatches("postgres 보안 업데이트", { name: "PostgreSQL", aliases: [] }), true);
});

test("systems: 자동 계산된 버전으로 업데이트 완료 처리", () => {
  saveSystems([{ id: "s-auto", name: "자동", techs: [{ id: "t-auto", name: "nginx", currentVersion: "1.26.2" }] }]);
  completeUpdate("s-auto", "t-auto", "2026-12-14", "1.26.3");
  const t = getSystems()[0].techs[0];
  assert.equal(t.currentVersion, "1.26.3");
  assert.equal(t.history.at(-1).to, "1.26.3");
  assert.throws(() => completeUpdate("s-auto", "t-auto", "", ""), /업데이트할 버전이 없습니다/);
});

test("systems: 시스템별 공지 처리와 업데이트 완료 되돌리기", async () => {
  const { ackPosts, unackPosts, undoUpdate } = await import("../src/systems.js");
  saveSystems([{ id: "s-u", name: "되돌리기", techs: [{ id: "t-u", name: "nginx", currentVersion: "1.26.0", targetVersion: "" }] }]);
  const { acked } = completeUpdate("s-u", "t-u", "2026-12-14", "1.26.3", ["p1", "p2"], { p1: "미확인", p2: "조치 필요" });
  assert.deepEqual(acked, ["p1", "p2"]);
  let t = getSystems()[0].techs[0];
  assert.equal(t.acks.p1.status, "done");
  // 화면에서 저장해도 처리 기록은 유지
  saveSystems([{ id: "s-u", name: "되돌리기", techs: [{ id: "t-u", name: "nginx", currentVersion: "1.26.3", acks: {} }] }]);
  assert.ok(getSystems()[0].techs[0].acks.p1);
  const { reopened, removed } = undoUpdate("s-u", "t-u");
  assert.deepEqual(reopened, ["p1", "p2"]);
  // 되돌리면 처리 전 공지 상태를 알려 줌 (공지 상태 복원용)
  assert.deepEqual(removed, { p1: "미확인", p2: "조치 필요" });
  t = getSystems()[0].techs[0];
  assert.equal(t.currentVersion, "1.26.0");
  assert.equal(t.history.length, 0);
  assert.deepEqual(t.acks, {});
  assert.throws(() => undoUpdate("s-u", "t-u"), /되돌릴 업데이트 이력이 없습니다/);
  ackPosts("s-u", "t-u", ["p3"], "na", "2026-12-14", { p3: "확인 중" });
  assert.equal(getSystems()[0].techs[0].acks.p3.status, "na");
  assert.deepEqual(unackPosts(null, null, ["p3"]), { p3: "확인 중" });
  assert.deepEqual(getSystems()[0].techs[0].acks, {});
});

test("systems: syncSelfRuntime은 sys-self의 Node.js·SQLite 실행 버전을 자동 반영", async () => {
  const { syncSelfRuntime } = await import("../src/systems.js");
  saveSystems([{
    id: "sys-self",
    name: "Security Watch (현재 실행 환경)",
    techs: [
      { id: "t-self-node", name: "Node.js", aliases: ["node"], currentVersion: "" },
      { id: "t-self-sqlite", name: "SQLite", aliases: ["sqlite3"], currentVersion: "" }
    ]
  }]);
  assert.equal(syncSelfRuntime({ nodeVersion: "25.2.1", sqliteVersion: "3.49.1" }), true);
  const techs = getSystems()[0].techs;
  assert.equal(techs[0].currentVersion, "25.2.1");
  assert.equal(techs[1].currentVersion, "3.49.1");
  // 이미 같으면 다시 쓰지 않음
  assert.equal(syncSelfRuntime({ nodeVersion: "25.2.1", sqliteVersion: "3.49.1" }), false);
});

test("summary: 이슈 시스템·업데이트 필요·긴급·미처리 공지 수식과 불변식 검증", async () => {
  const { summarizeOverview } = await import("../src/summary.js");
  const pNode = { id: "post-node", severity: "high", severityScore: 7.5 };
  const pMs = { id: "post-ms", severity: "critical", severityScore: 9.8 };
  const pMed = { id: "post-med", severity: "medium", severityScore: 5.3 };

  const systems = [
    {
      id: "sys-self", name: "Security Watch", issueCount: 1,
      techs: [
        { id: "t1", name: "Node.js", currentVersion: "25.2.1", needsUpdate: false, patched: true, issue: true, maxSeverity: "high", posts: [pNode] },
        { id: "t2", name: "Express", currentVersion: "5.3.0", needsUpdate: false, patched: false, issue: false, maxSeverity: "", posts: [] }
      ]
    },
    {
      id: "sys-dev", name: "개발 환경", issueCount: 2,
      techs: [
        { id: "t3", name: "Node.js", currentVersion: "22.13.0", needsUpdate: true, targetSource: "auto", patched: false, issue: true, maxSeverity: "high", posts: [pNode] },
        { id: "t4", name: "Docker", currentVersion: "", needsUpdate: false, patched: false, issue: true, maxSeverity: "medium", posts: [pMed] }
      ]
    },
    {
      id: "sys-cloud", name: "클라우드", issueCount: 1,
      techs: [
        { id: "t5", name: "Windows Server", currentVersion: "2022", needsUpdate: false, patched: false, issue: true, maxSeverity: "critical", posts: [pMs] }
      ]
    },
    {
      id: "sys-onprem", name: "내부 서버", issueCount: 1,
      techs: [
        // 공지 없이 수동 지정 업데이트만 있는 경우
        { id: "t6", name: "Nginx", currentVersion: "1.26.0", needsUpdate: true, targetSource: "manual", patched: false, issue: true, maxSeverity: "", posts: [] }
      ]
    },
    {
      id: "sys-ok", name: "정상 서버", issueCount: 0,
      techs: [
        { id: "t7", name: "PostgreSQL", currentVersion: "16.6", needsUpdate: false, patched: false, issue: false, maxSeverity: "", posts: [] }
      ]
    }
  ];

  const s = summarizeOverview(systems);
  assert.equal(s.totalSystems, 5);
  assert.equal(s.totalTechs, 7);
  assert.equal(s.issueSystemCount, 4);
  assert.equal(s.issueItemCount, 5);

  // 불변식 1: 조치 항목 상호 배타 분할 합 === issueItemCount
  assert.equal(s.updateCount, 2);
  assert.equal(s.checkCount, 1);
  assert.equal(s.noverCount, 1);
  assert.equal(s.patchedCount, 1);
  assert.equal(s.updateCount + s.checkCount + s.noverCount + s.patchedCount, s.issueItemCount);
  assert.equal(s.manualOnlyUpdateCount, 1);

  // 불변식 2: 고유 공지 기준 중복 제거 (post-node가 2개 시스템에 걸려도 1건)
  assert.equal(s.openPostCount, 3);
  assert.equal(s.criticalPostCount, 1);
  assert.equal(s.highPostCount, 1);
  assert.equal(s.mediumPostCount, 1);
  assert.equal(s.urgentPostCount, 2);
  assert.equal(s.criticalPostCount + s.highPostCount + s.mediumPostCount + s.lowPostCount + s.nonePostCount, s.openPostCount);

  // 항목 기준 심각도(itemBySeverity)와 공지 기준 심각도(postBySeverity) 구분 확인
  assert.equal(s.itemBySeverity.high, 2);
  assert.equal(s.postBySeverity.high, 1);
});

test("matcher: Windows·SQL 같은 일반 단어는 제목에서만 매칭", async () => {
  const { baseName } = await import("../src/aliases.js");
  assert.equal(baseName("Windows Server 2025"), "windows server");
  assert.equal(baseName("SQL Server 2022"), "sql server");
  const winSrv = { name: "Windows Server 2025" };
  const sqlSrv = { name: "SQL Server 2022" };
  const teamviewer = "TeamViewer 제품 보안 업데이트 권고\n개요 ... Windows용 TeamViewer 15.x 이하 버전에서 취약점 발생";
  assert.equal(techMatches(teamviewer, winSrv), false);
  const msMonthly = "2025년 12월 마이크로소프트 정기 보안 업데이트 권고\n영향받는 제품: Windows Server 2025, SQL Server 2022";
  assert.equal(techMatches(msMonthly, winSrv), true);
  assert.equal(techMatches(msMonthly, sqlSrv), true);
  const pg = "PostgreSQL 제품 보안 업데이트 권고\nSQL Injection 취약점 (CVE-2025-0001)";
  assert.equal(techMatches(pg, sqlSrv), false);
  assert.equal(techMatches(pg, { name: "PostgreSQL" }), true);
});

test("matcher: URL·부품명·다른 회사 공지의 지원 환경 표기는 오탐으로 보지 않음", () => {
  const node = { name: "Node.js", aliases: ["nodejs", "node"] };
  const ibm = "IBM 제품 보안 업데이트 권고\n□ 개요 o AIX 취약점\n□ 참고사이트 [1] https://www.ibm.com/support/pages/node/7298611";
  assert.equal(techMatches(ibm, node), false);
  const google = "Google 제품 보안 업데이트 권고\nBrotli 취약점 [4] https://nodejs.org/en/blog/vulnerability/x";
  assert.equal(techMatches(google, node), false);
  const mongo = "MongoDB 제품 보안 업데이트 권고\n□ 설명 o Node.js Driver에서 발생하는 취약점\nNode.js Driver | 7.8.0";
  assert.equal(techMatches(mongo, node), false);
  assert.equal(techMatches("Node.js 제품 보안 업데이트 권고\nNode.js 26.15.1 이상", node), true);

  const winSrv = { name: "Windows Server", aliases: ["windows", "microsoft", "윈도우"] };
  assert.equal(techMatches("NVIDIA 제품 보안 업데이트 권고\nVirtual GPU Manager (Azure Local, Windows Server)", winSrv), false);
  assert.equal(techMatches("Microsoft 제품 보안 업데이트 권고\nMicrosoft Exchange Server Subscription Edition RTM", winSrv), false);
  assert.equal(techMatches("MS 12월 보안 위협에 따른 정기 보안 업데이트 권고\nWindows Server 2025 | 긴급", winSrv), true);

  assert.equal(techMatches("MS 10월 보안 위협에 따른 정기 보안 업데이트 권고\n권한 상승 | SQLite | CVE-2026-1", { name: "SQLite" }), false);
  assert.equal(techMatches("PHP 보안 대응 수칙\n컨테이너 이미지(도커 등)도 별도 확인", { name: "Docker", aliases: ["도커"] }), false);
  assert.equal(techMatches("IIS NET 취약점 보안점검 권고\n본문", { name: "Windows IIS" }), true);
});

test("versions: 영향 버전 범위 밖의 공지는 다른 계열 버전을 권하지 않음", async () => {
  const { autoTargetVersion } = await import("../src/versions.js");
  const p = (id, rows) => ({ id, extracted_versions: rows.map(([affected, fixed]) => ({ product: "Node.js", affected, fixed })) });
  const only26 = p("b", [["26.0.0 이상 26.15.1 미만", "26.15.1 이상"]]);
  const multi = p("a", [["22.24.0 미만", "22.24.0 이상"], ["23.0.0 이상 24.24.0 미만", "24.24.0 이상"], ["25.0.0 이상 26.15.0 미만", "26.15.0 이상"]]);
  assert.deepEqual(autoTargetVersion({ name: "Node.js", currentVersion: "22.13.0" }, [only26, multi]), { ver: "22.24.0", post: "a" });
  assert.equal(autoTargetVersion({ name: "Node.js", currentVersion: "22.13.0" }, [only26]).patched, true);
  assert.equal(autoTargetVersion({ name: "Node.js", currentVersion: "26.15.0" }, [only26, multi]).ver, "26.15.1");
});

test("versions: KISA 공지의 해결 버전 표기 형식 (현재 버전 입력 안내)", async () => {
  const { kisaVersionExamples, versionKind } = await import("../src/versions.js");
  const posts = [
    { published_at: "2026-12-10", extracted_versions: [{ product: "Node.js", affected: "22.24.0 미만", fixed: "22.24.0 이상" }] },
    { published_at: "2026-11-19", extracted_versions: [{ product: "NGINX Open Source", fixed: "1.30.7" }, { product: "NGINX Plus", fixed: "37.3.0.1" }] },
    { published_at: "2026-11-01", extracted_versions: [{ product: "Microsoft IIS (Windows Server 2019)", fixed: "17763.9625" }] }
  ];
  assert.deepEqual(kisaVersionExamples({ name: "Node.js" }, posts).examples.map(e => e.ver), ["22.24.0"]);
  const ngx = kisaVersionExamples({ name: "Nginx" }, posts);
  assert.equal(ngx.kind, "version");
  assert.equal(ngx.parts, 3);
  assert.equal(kisaVersionExamples({ name: "Windows Server" }, posts).kind, "build");
  assert.equal(kisaVersionExamples({ name: "Python" }, posts).kind, "");
  assert.equal(versionKind("2022"), "year");
  assert.equal(versionKind("20348.2849"), "build");
});

test("versions: 공지별 영향 판정 (취약 / 해당 없음 / 확인 필요)", async () => {
  const { impactVerdict } = await import("../src/versions.js");
  const post = { extracted_versions: [
    { product: "Node.js", affected: "22.24.0 미만", fixed: "22.24.0 이상" },
    { product: "Node.js", affected: "25.0.0 이상 26.15.0 미만", fixed: "26.15.0 이상" }
  ] };
  assert.equal(impactVerdict({ name: "Node.js", currentVersion: "22.13.0" }, post).verdict, "vulnerable");
  assert.equal(impactVerdict({ name: "Node.js", currentVersion: "26.15.1" }, post).verdict, "safe");
  assert.equal(impactVerdict({ name: "Node.js", currentVersion: "" }, post).verdict, "unknown");
  assert.equal(impactVerdict({ name: "Node.js", currentVersion: "22.13.0" }, { extracted_versions: [] }).verdict, "unknown");
  const only26 = { extracted_versions: [{ product: "Node.js", affected: "26.0.0 이상 26.15.1 미만", fixed: "26.15.1 이상" }] };
  assert.equal(impactVerdict({ name: "Node.js", currentVersion: "22.13.0" }, only26).verdict, "safe");
});

test("systems: 현재 버전 변경 이력 자동 기록 (버전 대장)", async () => {
  const { logVersionChange } = await import("../src/systems.js");
  saveSystems([{ id: "s-l", name: "대장", techs: [{ id: "t-l", name: "nginx", currentVersion: "1.24.0" }] }]);
  let t = getSystems()[0].techs[0];
  assert.deepEqual(t.versionLog.map(e => [e.from, e.to, e.source]), [["", "1.24.0", "manual"]]);
  // 자동 저장으로 입력 중간값이 연달아 저장되면 하나로 합침
  saveSystems([{ id: "s-l", name: "대장", techs: [{ id: "t-l", name: "nginx", currentVersion: "1.26" }] }]);
  saveSystems([{ id: "s-l", name: "대장", techs: [{ id: "t-l", name: "nginx", currentVersion: "1.26.0" }] }]);
  t = getSystems()[0].techs[0];
  assert.deepEqual(t.versionLog.map(e => [e.from, e.to]), [["", "1.26.0"]]);
  // 출처가 다르면 따로 기록, 버전이 같으면 기록하지 않음
  saveSystems([{ id: "s-l", name: "대장", techs: [{ id: "t-l", name: "nginx", currentVersion: "1.26.3", versionSource: "collect" }] }]);
  saveSystems([{ id: "s-l", name: "대장", techs: [{ id: "t-l", name: "nginx", currentVersion: "1.26.3" }] }]);
  completeUpdate("s-l", "t-l", "2026-12-20", "1.28.0", []);
  t = getSystems()[0].techs[0];
  assert.deepEqual(t.versionLog.map(e => [e.from, e.to, e.source]),
    [["", "1.26.0", "manual"], ["1.26.0", "1.26.3", "collect"], ["1.26.3", "1.28.0", "update"]]);
  // 원래 값으로 되돌린 입력은 기록이 사라짐
  const log = logVersionChange([{ at: new Date().toISOString(), from: "1.0", to: "1.1", source: "manual" }], "1.1", "1.0", "manual");
  assert.deepEqual(log, []);
});

test("versions: 계열별 'X 미만' 표는 다른 계열 행을 현재 버전에 적용하지 않음", async () => {
  const { impactVerdict, autoTargetVersion } = await import("../src/versions.js");
  const post = { id: "p-line", published_at: "2026-10-23", extracted_versions: [
    { product: "Node.js", affected: "22.23.4 미만", fixed: "22.23.4 이상" },
    { product: "Node.js", affected: "24.22.1 미만", fixed: "24.22.1 이상" },
    { product: "Node.js", affected: "26.12.1 미만", fixed: "26.12.1 이상" }
  ] };
  const tech = (v) => ({ name: "Node.js", currentVersion: v });
  assert.equal(impactVerdict(tech("22.24.0"), post).verdict, "safe");
  assert.equal(impactVerdict(tech("22.13.0"), post).verdict, "vulnerable");
  assert.equal(autoTargetVersion(tech("22.24.0"), [post])?.ver || "", "");
  assert.equal(autoTargetVersion(tech("22.13.0"), [post])?.ver, "22.23.4");
  // 계열이 하나뿐이면 'X 미만'은 그 아래 전체
  assert.equal(impactVerdict(tech("1.20.0"), { extracted_versions: [{ product: "Node.js", affected: "1.30.6 이하", fixed: "1.30.7" }] }).verdict, "vulnerable");
});

test("agents: 자동 보고 토큰 확인과 보고 내용 변환", async () => {
  await import("../public/version-guide.js");
  const { issueToken, systemIdByToken } = await import("../src/agentTokens.js");
  const { parseAgentReport } = await import("../src/agents.js");
  const tok = issueToken("s-agent");
  assert.equal(systemIdByToken(tok), "s-agent");
  assert.equal(systemIdByToken(tok + "x"), null);
  assert.equal(systemIdByToken(""), null);
  const techs = [{ id: "a", name: "Node.js", currentVersion: "22.13.0" }, { id: "b", name: "Nginx" }, { id: "c", name: "Docker" }];
  const rows = parseAgentReport("SW|Node.js|v22.24.0\r\nSW|nginx|nginx version: nginx/1.26.3\nSW|Docker|error during connect\nnoise", techs, globalThis);
  assert.deepEqual(rows.map(r => [r.techId, r.to]), [["a", "22.24.0"], ["b", "1.26.3"], ["c", ""]]);
});

test("edition/agents: 허용 IP(CIDR), 토큰 해시 저장, 첫 IP 고정, 의심 변경 보류", async () => {
  const { ipAllowed } = await import("../src/edition.js");
  assert.equal(ipAllowed("10.0.0.5", []), true);
  assert.equal(ipAllowed("::ffff:192.168.0.77", ["192.168.0.0/24"]), true);
  assert.equal(ipAllowed("192.168.1.77", ["192.168.0.0/24", "10.0.0.5"]), false);
  assert.equal(ipAllowed("10.0.0.5", ["192.168.0.0/24", "10.0.0.5"]), true);

  const { issueToken, systemIdByToken, checkSource } = await import("../src/agentTokens.js");
  const { splitSuspicious, getAgent } = await import("../src/agents.js");
  const { compareVersions, parseVersion } = await import("../src/versions.js");
  const tok = issueToken("s-pin");
  const raw = fs.readFileSync(path.join(tmpDir, "data", "agents.json"), "utf8");
  assert.ok(!raw.includes(tok), "토큰 원문은 저장하지 않음");
  assert.equal(systemIdByToken(tok), "s-pin");
  assert.equal(checkSource("s-pin", "10.0.0.5").ok, true);
  assert.equal(checkSource("s-pin", "10.0.0.5").ok, true);
  assert.equal(checkSource("s-pin", "10.0.0.9").ok, false);
  assert.equal(getAgent("s-pin").pinnedIp, "10.0.0.5");
  issueToken("s-pin"); // 재발급하면 고정 해제
  assert.equal(getAgent("s-pin").pinnedIp, undefined);

  const { apply, held } = splitSuspicious([
    { techId: "a", name: "nginx", from: "1.26.0", to: "1.26.3" },
    { techId: "b", name: "node", from: "22.24.0", to: "18.0.0" },
    { techId: "c", name: "pg", from: "16.4", to: "17.2" },
    { techId: "d", name: "new", from: "", to: "3.1.0" },
    { techId: "e", name: "same", from: "1.0", to: "1.0" }
  ], compareVersions, parseVersion);
  assert.deepEqual(apply.map(r => r.techId), ["a", "d"]);
  assert.deepEqual(held.map(r => [r.techId, r.reason]), [["b", "버전이 낮아짐"], ["c", "메이저 버전이 바뀜"]]);
});

test("보안: 점검·설치 스크립트에 이름으로 명령을 끼워 넣을 수 없음", async () => {
  await import("../public/version-guide.js");
  const evil = "Node.js’; Start-Process calc; ’";
  const ps = globalThis.buildVersionScript("A\nRemove-Item C:\\x", [{ name: evil }], "ps").script;
  assert.ok(ps.includes("SW 'Node.js’’; Start-Process calc; ’’' { node -v }"), "PowerShell 스마트 따옴표도 두 번 써서 문자열 안에 가둠");
  assert.ok(!/\nRemove-Item/.test(ps), "줄바꿈으로 주석을 끊고 명령을 넣을 수 없음");
  const sh = globalThis.buildVersionScript("s", [{ name: "node.js'; rm -rf / #" }], "sh").script;
  assert.ok(sh.includes(`sw 'node.js'\\''; rm -rf / #' 'node -v'`));
  // 저장할 때도 이름의 제어 문자는 공백으로
  saveSystems([{ id: "s-x", name: "줄\n바꿈", techs: [{ id: "t-x", name: "a\r\nb" }] }]);
  assert.equal(getSystems()[0].name, "줄 바꿈");
  assert.equal(getSystems()[0].techs[0].name, "a  b");
});

test("보안: 메일 비밀번호는 암호화해서만 저장하고, 예전 평문 설정은 자동 변환", async () => {
  const { saveMail, mailConfig, mailPublic } = await import("../src/settings.js");
  const { protect, unprotect } = await import("../src/secret.js");
  const file = path.join(tmpDir, "data", "settings.json");
  saveMail({ host: "smtp.example.test", port: "465", secure: true, user: "u", pass: "S3cret!한글", from: "a@b.c", to: "x@y.z" });
  const raw = fs.readFileSync(file, "utf8");
  assert.ok(!raw.includes("S3cret"), "파일에 평문 비밀번호가 없음");
  assert.match(JSON.parse(raw).mail.passEnc, /^(dpapi|aes):/);
  assert.equal(mailConfig().pass, "S3cret!한글");
  assert.equal(mailPublic().encrypted, true);
  assert.equal(mailPublic().pass, undefined, "화면으로 비밀번호를 보내지 않음");
  // 비밀번호 칸을 비워 저장하면 기존 비밀번호 유지
  saveMail({ host: "smtp.example.test", port: "465", secure: true, user: "u", pass: "", from: "a@b.c", to: "x@y.z" });
  assert.equal(mailConfig().pass, "S3cret!한글");
  // 암호문이 바뀌면 풀리지 않음 (조작 감지)
  const enc = protect("abc");
  assert.equal(unprotect(enc), "abc");
  assert.throws(() => unprotect(enc.slice(0, -6) + "AAAAAA"));
  fs.unlinkSync(file);
});
