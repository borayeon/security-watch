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
const { initDb, insertPost, listPosts, recomputeMatches, updateStatus } = await import("../src/db.js");
const { saveSystems, completeUpdate, getSystems, mergeSystems } = await import("../src/systems.js");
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

test("self: 예전 sys-self는 목록에서 빠지고, 버전 기록과 사용자가 넣은 기술은 남음", async () => {
  const { withoutSelf, getDeletedHistory, replaceSystems } = await import("../src/systems.js");
  const node = { id: "t-self-node", name: "Node.js", currentVersion: "24.1.0", versionLog: [{ at: "2026-01-01T00:00:00Z", from: "", to: "24.1.0", source: "manual" }] };
  const mine = { id: "t-mine", name: "PostgreSQL", currentVersion: "17.1" };
  assert.deepEqual(withoutSelf([{ id: "sys-self", name: "x", techs: [node, mine, { id: "t-self-sqlite", name: "MariaDB" }] }])[0].techs.map(t => t.name), ["PostgreSQL", "MariaDB"]);
  const other = { id: "s-1", name: "서버", techs: [mine] };
  replaceSystems([{ id: "sys-self", name: "Security Watch (현재 실행 환경)", techs: [node] }, other]);
  assert.deepEqual(getSystems().map(s => s.id), ["s-1"]);
  saveSystems(getSystems());
  assert.ok(!fs.readFileSync(process.env.SYSTEMS_FILE, "utf8").includes("sys-self"));
  assert.equal(getDeletedHistory().filter(d => d.tech === "Node.js" && d.versionLog[0].to === "24.1.0").length, 1);
});

test("self: 든 부품의 영향 여부와 할 일(새 버전 받기 / 준비 중 / 확인 못 함)", async () => {
  const { checkParts, selfParts, selfState, refreshLatest, selfAlertRow } = await import("../src/self.js");
  assert.deepEqual(selfParts().map(p => p.name), ["Node.js", "OpenSSL", "SQLite", "Express", "Nodemailer"]);
  const post = { id: "p", title: "Node.js 제품 보안 업데이트 권고", content: "", extracted_versions: [{ product: "Node.js", affected: "23.0.0 이상 24.24.0 미만", fixed: "24.24.0 이상" }] };
  const run = (v) => checkParts([{ name: "Node.js", aliases: ["node"], currentVersion: v }], [post])[0].notices.length;
  assert.equal(run("24.20.0"), 1);
  assert.equal(run("24.24.0"), 0);
  assert.equal(selfState(false, { ok: false }, "1.0.1"), "ok");
  assert.equal(selfState(true, { ok: false }, "1.0.1"), "unknown");
  assert.equal(selfState(true, { ok: true, version: "1.0.1" }, "1.0.1"), "waiting");
  assert.equal(selfState(true, { ok: true, version: "1.0.0" }, "1.0.1"), "waiting");
  assert.equal(selfState(true, { ok: true, version: "1.0.10" }, "1.0.9"), "update");
  let calls = 0;
  const f = async () => { calls++; return { ok: true, json: async () => ({ tag_name: "v9.9.9" }) }; };
  await refreshLatest(f); await refreshLatest(f);
  assert.equal(calls, 1);
  assert.equal(selfAlertRow({ state: "waiting" }), null);
  assert.equal(selfAlertRow({ state: "update", latest: "9.9.9", severity: "high", count: 2 }).id, "self:9.9.9");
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

test("MSRC 보강: KISA MS 정기 공지에 SQL Server 빌드 번호를 넣어 업데이트할 버전 계산", async () => {
  const { msrcRows, msrcMonthId, isMsMonthlyBulletin } = await import("../src/msrc.js");
  const { autoTargetVersion, kisaVersionExamples } = await import("../src/versions.js");
  const fix = (id, build, kb, ...cves) => cves.map(cve => ({ CVE: cve, Remediations: [{ Type: 2, FixedBuild: build, Description: { Value: kb }, ProductID: [id] }] }));
  const doc = {
    ProductTree: { Branch: [{ Branch: [{ Product: [
      { ProductID: "1", Value: "Microsoft SQL Server 2022 for x64-based Systems (GDR)" },
      { ProductID: "2", Value: "Microsoft SQL Server 2022 for x64-based Systems (CU28)" },
      { ProductID: "3", Value: "Microsoft SQL Server 2019 for x64-based Systems (GDR)" },
      { ProductID: "4", Value: "azl3 nginx 1.30.8-1 on Azure Linux 3.0" }
    ] }] }] },
    Vulnerability: [
      ...fix("1", "16.0.1230.4", "5136059", "CVE-2026-1", "CVE-2026-2"),
      ...fix("2", "16.0.4335.5", "5133578", "CVE-2026-1"),
      ...fix("3", "15.0.2220.5", "5136061", "CVE-2026-1"),
      ...fix("4", "1.30.9-1", "Release Notes", "CVE-2026-3")
    ]
  };
  const rows = msrcRows(doc);
  assert.equal(rows.length, 3, "Azure Linux 패키지는 넣지 않음");
  assert.equal(rows.find(r => /2022.*GDR/.test(r.product)).fixed, "16.0.1230.4 (KB5136059)");
  assert.equal(rows.find(r => /2022.*GDR/.test(r.product)).cve, "CVE-2026-1, CVE-2026-2");
  assert.ok(isMsMonthlyBulletin("MS 12월 보안 위협에 따른 정기 보안 업데이트 권고"));
  assert.ok(!isMsMonthlyBulletin("Microsoft 제품 보안 업데이트 권고"));
  assert.equal(msrcMonthId({ title: "MS 12월 보안 위협에 따른 정기 보안 업데이트 권고", content: "[3] https://msrc.microsoft.com/update-guide/releaseNote/2026-Dec", published_at: "2026-12-09" }), "2026-Dec");
  assert.equal(msrcMonthId({ title: "MS 1월 보안 위협에 따른 정기 보안 업데이트 권고", content: "", published_at: "2026-01-14" }), "2026-Jan");

  const post = { id: "p", extracted_versions: rows };
  const sql = (v) => ({ name: "SQL Server 2022", aliases: [], currentVersion: v });
  assert.equal(autoTargetVersion(sql("16.0.1000.6"), [post]).ver, "16.0.1230.4", "RTM은 GDR 빌드로");
  assert.equal(autoTargetVersion(sql("16.0.1000.6"), [post]).kb, "5136059", "KB 번호도 함께");
  assert.equal(autoTargetVersion(sql("16.0.4200.1"), [post]).ver, "16.0.4335.5", "CU 사용 중이면 CU 빌드로");
  assert.ok(autoTargetVersion(sql("16.0.4335.5"), [post]).patched);
  assert.equal(autoTargetVersion({ name: "nginx", aliases: [], currentVersion: "1.30.8" }, [post]), null);
  assert.equal(autoTargetVersion({ name: ".NET Framework", aliases: [".net", "net framework", "microsoft"], currentVersion: "4.8.03761" }, [post]), null, "microsoft 같은 일반 키워드만으로 SQL Server 행을 쓰지 않음");
  const ex = kisaVersionExamples({ name: "SQL Server 2022", aliases: [] }, [post]);
  assert.ok(ex.examples.every(e => /2022/.test(e.product)), "다른 SQL Server 버전 행은 입력 예시에서 제외");
});

test("백업: 시스템·처리 기록·공지 상태를 파일 하나로 내보내고 그대로 되돌림 (메일 비밀번호 제외)", async () => {
  const { buildBackup, restoreBackup, applyPendingStates, autoBackup, backupDir } = await import("../src/backup.js");
  const { updateSettings, getSettings } = await import("../src/settings.js");
  const link = (n) => `https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&menuNo=205020&nttId=${n}`;
  saveSystems([{ id: "sys-b", name: "백업 서버", techs: [{ id: "t-b", name: "nginx", aliases: [], currentVersion: "1.26.0", targetVersion: "" }] }]);
  ackPostsForTest();
  insertPost({ id: "b1", title: "nginx 보안 업데이트 권고", link: link(90001), publishedAt: "2026-12-01", content: "nginx", matches: [], cves: [], extractedVersions: [] });
  updateStatus("b1", "영향 없음", "2026-12-02");
  updateSettings({ mail: { host: "smtp.example.com", to: "a@example.com", passEnc: "SECRET" } });

  const b = buildBackup();
  assert.equal(b.app, "security-watch");
  assert.equal(b.systems[0].techs[0].acks.x.status, "na");
  assert.deepEqual(b.postStates.find(p => p.id === "b1"), { id: "b1", nttId: "90001", title: "nginx 보안 업데이트 권고", status: "영향 없음", actionDate: "2026-12-02" });
  assert.equal(JSON.stringify(b).includes("SECRET"), false, "메일 비밀번호는 백업에 넣지 않음");

  // 다른 PC로 옮긴 상황: 데이터가 바뀌었고 아직 들어오지 않은 공지(90002)의 상태도 있음
  saveSystems([{ id: "sys-other", name: "다른 서버", techs: [] }]);
  updateStatus("b1", "미확인", "");
  updateSettings({ mail: { host: "smtp.local", passEnc: "HERE" } });
  b.postStates.push({ id: "b2", nttId: "90002", title: "다른 공지", status: "조치 완료", actionDate: "2026-12-03" });
  const r = restoreBackup(b);
  assert.equal(r.applied, 1);
  assert.equal(r.pending, 1);
  assert.ok(fs.existsSync(path.join(backupDir(), r.safety)), "바꾸기 전 데이터를 안전 백업");
  assert.equal(getSystems()[0].name, "백업 서버");
  assert.equal(getSystems()[0].techs[0].acks.x.status, "na", "처리 기록도 복원");
  const b1 = listPosts({ limit: 0 }).find(p => p.id === "b1");
  assert.equal(b1.status, "영향 없음");
  assert.equal(b1.action_date, "2026-12-02");
  assert.equal(getSettings().mail.host, "smtp.example.com");
  assert.equal(getSettings().mail.passEnc, "HERE", "이 PC의 메일 비밀번호는 유지");

  // 다시 백업해도 아직 적용 못 한 공지 상태를 잃지 않음
  assert.ok(buildBackup().postStates.some(p => p.nttId === "90002"));
  insertPost({ id: "b2x", title: "다른 공지", link: link(90002), publishedAt: "2026-12-03", content: "", matches: [], cves: [], extractedVersions: [] });
  assert.equal(applyPendingStates(), 1);
  assert.equal(listPosts({ limit: 0 }).find(p => p.id === "b2x").status, "조치 완료");
  assert.equal(applyPendingStates(), 0);

  assert.throws(() => restoreBackup({ app: "other", systems: [] }), /백업 파일이 아닙니다/);
  assert.ok(autoBackup());
  assert.equal(autoBackup(), null, "자동 백업은 하루 한 번");

  function ackPostsForTest() {
    const list = getSystems();
    list[0].techs[0].acks = { x: { status: "na", at: "2026-12-02", by: "manual", prev: "" } };
    fs.writeFileSync(process.env.SYSTEMS_FILE, JSON.stringify(list));
  }
});

test("공용 폴더 모드: 동시 편집 합치기 (서로 다른 칸은 둘 다, 지움·추가 반영)", () => {
  const base = [{ id: "s1", name: "웹", techs: [{ id: "t1", name: "nginx", currentVersion: "1.0", targetVersion: "" }, { id: "t2", name: "php", currentVersion: "8.1" }] },
    { id: "s2", name: "DB", techs: [] }];
  const disk = structuredClone(base);
  disk[0].techs[1].currentVersion = "8.2";                 // 남이 php 버전 변경
  disk.push({ id: "s3", name: "남이 추가", techs: [] });   // 남이 시스템 추가
  disk[0].techs[0].acks = { p1: { status: "done" } };     // 서버 기록은 디스크 것 유지
  const mine = structuredClone(base);
  mine[0].techs[0].targetVersion = "1.2";                  // 내가 nginx 목표 버전 변경
  mine.splice(1, 1);                                         // 내가 DB 시스템 삭제
  const out = mergeSystems(base, disk, mine);
  assert.deepEqual(out.map(s => s.id), ["s1", "s3"]);
  assert.equal(out[0].techs[0].targetVersion, "1.2");
  assert.equal(out[0].techs[1].currentVersion, "8.2");
  assert.deepEqual(out[0].techs[0].acks, { p1: { status: "done" } });
});

// public/app.js의 저장 코드를 그대로 가져와, 서버 대신 saveSystemsMerged에 바로 이어 붙임
async function saveHarness(list) {
  const { saveSystemsMerged, systemsRev } = await import("../src/systems.js");
  saveSystems(list);
  const src = fs.readFileSync(path.resolve("public/app.js"), "utf8").replace(/\r\n/g, "\n");
  const part = (re) => { const m = src.match(re); assert.ok(m, String(re)); return m[0]; };
  const nop = () => {};
  const gate = { hold: null, sent: null };
  const ctx = vm.createContext({
    structuredClone, clearTimeout: nop, setTimeout: () => 0, // 자동 저장 시계는 멈추고 시험에서 직접 부름
    document: { getElementById: () => null, activeElement: null },
    markRefreshed: nop, renderSystems: nop, renderSystemsKeepFocus: nop, renderIssues: nop, renderLedger: nop,
    setSaveState: nop, loadPosts: nop, loadStats: nop, note: nop, tell: nop,
    api: async (_url, o) => {
      const body = JSON.parse(o.body), again = Array.isArray(body.base);
      const saved = saveSystemsMerged(again ? body.systems : body, o.headers["X-Base-Rev"], again ? body.base : null);
      const rev = systemsRev();
      gate.sent?.();
      await gate.hold;
      vm.runInContext(`lastSysRev = "${rev}"`, ctx);
      return structuredClone(saved);
    }
  });
  vm.runInContext([
    "let data = [], edit = [], dirty = false, lastDataJson = '';",
    part(/let lastSysRev = [^\n]+/), part(/let editBaseSent = [^\n]+/),
    part(/let editSeq = [^\n]+/), part(/let saveTimer = [^\n]+/), part(/let savePromise = [^\n]+/),
    part(/function applyServerSystems\([\s\S]*?\n\}/), part(/function setDirty\([\s\S]*?\n\}/), part(/async function saveAll\([\s\S]*?\n\}/)
  ].join("\n"), ctx);
  const run = (code) => vm.runInContext(code, ctx);
  ctx.first = getSystems();
  run(`lastSysRev = "${systemsRev()}"; applyServerSystems(first, { forceRender: true })`);
  return {
    run,
    edit: (code) => run(`${code}; setDirty(true)`),
    save: () => run("saveAll(true)"),
    // 저장 요청이 서버에 닿은 뒤, 답이 오기 전에 during을 실행
    async saveWhile(during) {
      let release;
      gate.hold = new Promise(r => { release = r; });
      const reached = new Promise(r => { gate.sent = r; });
      const p = run("saveAll(true)");
      await reached;
      during();
      gate.hold = gate.sent = null;
      release();
      await p;
    }
  };
}
const saveBase = () => [
  { id: "s1", name: "웹", techs: [{ id: "t1", name: "nginx", currentVersion: "1.26.0" }, { id: "t2", name: "PHP", currentVersion: "8.1.2" }] },
  { id: "s2", name: "DB", techs: [{ id: "t3", name: "PostgreSQL", currentVersion: "16.4" }] }];

test("자동 저장: 저장하는 동안 원래 값으로 되돌려도 그 값이 저장됨", async () => {
  const h = await saveHarness(saveBase());
  h.edit("edit[0].techs[0].currentVersion = ''; edit[1].name = 'DB2'; edit[0].techs[1].targetVersion = '9'; edit[0].techs[1].aliases = ['x']; edit[1].techs.push({ id: 't9', name: 'Redis' })");
  await h.saveWhile(() => {
    assert.equal(getSystems()[0].techs[0].currentVersion, "");
    h.edit("edit[0].techs[0].currentVersion = '1.26.0'; edit[1].name = 'DB'; edit[0].techs[1].targetVersion = ''; edit[0].techs[1].aliases = []; edit[1].techs.pop()");
  });
  // 두 번째 저장 중에도 또 고침
  await h.saveWhile(() => h.edit("edit[0].techs[1].currentVersion = '8.3.0'"));
  await h.saveWhile(() => h.edit("edit[0].techs[1].currentVersion = '8.1.2'"));
  await h.save();
  const [web, db] = getSystems();
  assert.equal(web.techs[0].currentVersion, "1.26.0");
  assert.equal(web.techs[1].currentVersion, "8.1.2");
  assert.equal(web.techs[1].targetVersion, "");
  assert.deepEqual(web.techs[1].aliases, []);
  assert.equal(db.name, "DB");
  assert.deepEqual(db.techs.map(t => t.id), ["t3"]); // 저장 중에 지운 기술이 되살아나지 않음
  assert.equal(h.run("dirty"), false);
  assert.equal(h.run("editBaseSent"), null);
  assert.equal(h.run("edit[0].techs[0].currentVersion"), "1.26.0");
});

test("자동 저장: 저장하는 동안 또 고쳐도 다른 PC가 바꾼 칸은 덮어쓰지 않음", async () => {
  const h = await saveHarness(saveBase());
  const other = (fn) => { const l = getSystems(); fn(l); saveSystems(l); };
  other(l => { l[0].techs[1].currentVersion = "8.3.9"; });          // 내 첫 저장 전에 다른 PC가 바꿈
  h.edit("edit[0].techs[0].currentVersion = ''");
  await h.saveWhile(() => {
    h.edit("edit[0].techs[0].currentVersion = '1.26.0'");
    other(l => { l[1].techs[0].currentVersion = "16.9"; l.push({ id: "s3", name: "새 서버", techs: [] }); }); // 두 저장 사이에도 바꿈
  });
  await h.save();
  const out = getSystems();
  assert.deepEqual(out.flatMap(s => s.techs).map(t => t.currentVersion), ["1.26.0", "8.3.9", "16.9"]);
  assert.deepEqual(out.map(s => s.id), ["s1", "s2", "s3"]);
  assert.equal(h.run("edit[0].techs[1].currentVersion"), "8.3.9"); // 화면에도 다른 PC 값이 보임
});

test("OS 기술: 괄호 안 플랫폼 표기만 같은 다른 회사 제품 행은 쓰지 않음, Hotpatch 행은 일반 행이 있으면 제외", async () => {
  const { kisaVersionExamples, autoTargetVersion, impactVerdict } = await import("../src/versions.js");
  const nvidia = { published_at: "2026-12-07", extracted_versions: [
    { product: "Virtual GPU Manager (Azure Local, Windows Server)", affected: "vGPU 19.5(582.51) 이하", fixed: "vGPU 19.6(582.78)" }] };
  const ms = { published_at: "2026-12-11", extracted_versions: [
    { product: "Microsoft IIS (Windows Server 2025)", affected: "26100.34034 미만", fixed: "26100.34034 이상" },
    { product: "Microsoft IIS (Windows Server 2025 Hotpatch)", affected: "26100.33922 미만", fixed: "26100.33922 이상" },
    { product: "Microsoft IIS (Windows 10 1607, Windows Server 2016)", affected: "14393.9784 미만", fixed: "14393.9784 이상" }] };
  const ws25 = { name: "Windows Server 2025", aliases: [], currentVersion: "26100.30000" };
  const g = kisaVersionExamples(ws25, [nvidia, nvidia, ms]);
  assert.equal(g.kind, "build");
  assert.deepEqual(g.examples.map(e => e.ver), ["26100.34034"]);
  assert.equal(autoTargetVersion(ws25, [nvidia, ms]).ver, "26100.34034");
  assert.equal(impactVerdict(ws25, nvidia).verdict, "unknown");
  assert.equal(autoTargetVersion({ name: "Windows Server 2016 Standard", aliases: [], currentVersion: "14393.7515" }, [nvidia, ms]).ver, "14393.9784");
});

test("엑셀 현황 파일: 올바른 ZIP, 시트 이름, 수식으로 실행되지 않는 글자", async () => {
  const { buildStatusWorkbook } = await import("../src/exportBook.js");
  const zlib = await import("node:zlib");
  const systems = [{ id: "s1", name: "시스템 & <A>", techs: [{ id: "t1", name: "Nginx", currentVersion: "1.2.3", aliases: ["nginx"], needsUpdate: true, effectiveTarget: "1.2.4", issue: true,
    posts: [{ id: "p1", title: "=HYPERLINK(\"x\") 공지", severity: "높음", severityScore: 8.1, status: "미확인", due: "2026-01-01", published_at: "2025-12-01", cves: ["CVE-2025-1"], link: "https://example.com/a", impact: { verdict: "vulnerable" } }],
    versionLog: [{ at: "2025-12-02T00:00:00Z", from: "1.2.2", to: "1.2.3", source: "manual" }], handled: [] }] }];
  const posts = [{ id: "p1", title: "공지 & <태그>", relevance: "matched", status: "미확인", matched_technologies: [{ name: "Nginx" }], cves: [], published_at: "2025-12-01" }];
  const buf = buildStatusWorkbook({ systems, posts });
  assert.equal(buf.readUInt32LE(0), 0x04034b50);
  // 중앙 디렉터리에서 파일 꺼내 압축 풀기
  const files = {};
  let off = buf.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
  while (off >= 0 && buf.readUInt32LE(off) === 0x02014b50) {
    const csize = buf.readUInt32LE(off + 20), nlen = buf.readUInt16LE(off + 28), loc = buf.readUInt32LE(off + 42);
    const name = buf.slice(off + 46, off + 46 + nlen).toString();
    const lnlen = buf.readUInt16LE(loc + 26);
    files[name] = zlib.inflateRawSync(buf.slice(loc + 30 + lnlen, loc + 30 + lnlen + csize)).toString();
    off += 46 + nlen;
  }
  assert.match(files["xl/workbook.xml"], /name="조치할 것"/);
  assert.match(files["xl/workbook.xml"], /name="버전 대장"/);
  assert.match(files["xl/workbook.xml"], /name="업데이트 기록"/);
  assert.doesNotMatch(files["xl/workbook.xml"], /name="보안공지"/);
  const issue = files["xl/worksheets/sheet1.xml"];
  assert.match(issue, /t="inlineStr"><is><t xml:space="preserve">=HYPERLINK\(&quot;x&quot;\) 공지/);
  assert.doesNotMatch(issue, /<f>/);
  assert.match(files["xl/worksheets/sheet2.xml"], /시스템 &amp; &lt;A&gt;/);
  assert.match(files["xl/worksheets/sheet3.xml"], /1\.2\.2/);
  assert.match(files["xl/worksheets/_rels/sheet1.xml.rels"], /https:\/\/example.com\/a/);
});

test("버전 기록: 업데이트 완료한 공지를 남기고, 지운 기술의 기록도 보관", async () => {
  const { getDeletedHistory } = await import("../src/systems.js");
  saveSystems([{ id: "s-h", name: "기록", techs: [{ id: "t-h", name: "OpenSSL", currentVersion: "3.0.1" }] }]);
  completeUpdate("s-h", "t-h", "2026-12-20", "3.0.2", ["post-x"]);
  const t = getSystems()[0].techs[0];
  assert.deepEqual(t.versionLog.at(-1).notices, ["post-x"]);
  const before = getDeletedHistory().length;
  saveSystems([{ id: "s-h", name: "기록", techs: [] }]);
  const kept = getDeletedHistory().slice(before);
  assert.equal(kept.length, 1);
  assert.equal(kept[0].tech, "OpenSSL");
  assert.deepEqual(kept[0].versionLog.map(e => e.to), ["3.0.1", "3.0.2"]);
});

test("보고서: 기간·건수·메일 문안이 맞고, 확인만 남은 항목은 뺌", async () => {
  const { buildReport, periodRange, noticeGist } = await import("../src/report.js");
  const now = new Date(2026, 11, 24, 10);
  assert.deepEqual(periodRange("last", now), { from: "2026-11-01", to: "2026-11-30" });
  assert.deepEqual(periodRange("last", new Date(2027, 0, 31)), { from: "2026-12-01", to: "2026-12-31" });
  assert.deepEqual(periodRange("month", now), { from: "2026-12-01", to: "2026-12-24" });
  const content = "□ 설명\no Nginx에서 발생하는 SQL Injection 취약점(CVE-2026-1) [1]";
  assert.equal(noticeGist({ content }), "SQL 삽입 취약점 해결");
  const post = (id, verdict) => ({ id, title: `공지 ${id}`, link: "https://example.com/" + id, published_at: "2026-12-01", severity: "high", severityScore: 8, impact: { verdict } });
  const systems = [{ id: "s1", name: "웹 <서버>", techs: [
    { id: "a", name: "Nginx", currentVersion: "1.2", issue: true, needsUpdate: true, effectiveTarget: "1.3", targetSource: "auto", autoTargetPost: "p2", maxSeverity: "high", maxSeverityScore: 8, posts: [post("p1", "vulnerable"), post("p2", "vulnerable")],
      history: [{ at: "2026-12-10", from: "1.1", to: "1.2", acked: ["p0"] }, { at: "2026-11-10", from: "1.0", to: "1.1" }] },
    { id: "b", name: "Redis", currentVersion: "7", issue: true, maxSeverity: "high", maxSeverityScore: 8, posts: [post("p3", "safe")], acks: { p9: { status: "na", at: "2026-12-11", by: "manual" } } }] },
    { id: "s2", name: "DB", techs: [] }];
  const certs = [{ name: "", host: "a.example.com", port: 443, validTo: "2027-01-01T00:00:00Z", daysLeft: 7, level: "danger" }];
  const r = buildReport({ systems, posts: [{ id: "p2", content, cves: [] }], certs, options: { period: "month", detail: "full", author: "홍길동" }, now });
  assert.deepEqual(r.kpis.map(k => k.value), [1, 1, 1, 2]);
  assert.match(r.sections[0].note, /공지 확인만 남은 1건/);
  assert.equal(r.sections[0].rows[0][5].v, "공지 p2");
  assert.ok(r.sections.some(s => /SSL 인증서/.test(s.title)));
  const mail = r.mail.lines.map(l => l.t).join("\n");
  assert.match(mail, /웹 <서버>: Nginx 1\.2 → 1\.3 업데이트 필요/);
  assert.match(mail, /주요 내용: SQL 삽입 취약점 해결/);
  assert.match(mail, /홍길동 드림/);
  const one = buildReport({ systems, certs, options: { system: "s2" }, now });
  assert.equal(one.kpis[3].value, 0);
  assert.ok(!one.sections.some(s => /SSL/.test(s.title)));
  const { buildDocx } = await import("../src/docx.js");
  const buf = buildDocx(r);
  assert.equal(buf.readUInt32LE(0), 0x04034b50);
  assert.ok(buf.includes("word/document.xml"));
});

test("versions: 이름이 비슷한 다른 제품의 버전을 섞지 않음", async () => {
  const { autoTargetVersion, impactVerdict, productRows } = await import("../src/versions.js");
  const rows = (name, products, currentVersion) => productRows({ name, currentVersion }, products.map(product => ({ product }))).map(v => v.product);
  assert.deepEqual(rows("Nginx", ["nginx", "NGINX Open Source", "NGINX Plus", "nginx-ui", "NGINX Ingress Controller", "NGINX Gateway Fabric", "NGINX Instance Manager"]), ["nginx", "NGINX Open Source", "NGINX Plus"]);
  assert.deepEqual(rows("nginx-ui", ["NGINX Open Source", "nginx-ui"]), ["nginx-ui"]);
  assert.deepEqual(rows("MongoDB", ["MongoDB Server", "Spring Data MongoDB"]), ["MongoDB Server"]);
  assert.deepEqual(rows("Kafka", ["Apache Kafka", "Spring for Apache Kafka", "Splunk Connect for Kafka"]), ["Apache Kafka"]);
  assert.deepEqual(rows("GitLab", ["GitLab CE/EE", "GitLab AI Gateway"]), ["GitLab CE/EE"]);
  assert.deepEqual(rows("Docker", ["Docker Engine", "Docker Desktop", "Trivy (바이너리/Action/Docker)"]), ["Docker Engine"]);
  assert.deepEqual(rows("Splunk Enterprise", ["Splunk AI Toolkit", "Splunk MCP Server app"]), []);
  assert.deepEqual(rows("Keycloak", ["Keycloak", "Red Hat build of Keycloak"]), ["Keycloak"]);
  assert.deepEqual(rows("Ubuntu", ["Ubuntu 24.04 LTS", "APT (Ubuntu)", "Virtual GPU Manager (XenServer, Ubuntu)"]), ["Ubuntu 24.04 LTS"]);
  assert.deepEqual(rows("Apache", ["Apache Tomcat", "Apache HTTP Server"], "2.4.58"), ["Apache HTTP Server"]);
  // 같은 제품의 다른 표기는 그대로
  assert.deepEqual(rows("Jira", ["Jira Software Data Center", "Jira Service Management Data Center"]).length, 2);
  assert.deepEqual(rows("React", ["react-server-dom-webpack"]).length, 1);
  assert.deepEqual(rows("VMware Workstation (Windows)", ["VMware Workstation (Windows)"]).length, 1);
  assert.deepEqual(rows("IIS", ["Microsoft IIS (Windows Server 2022, Hotpatch 포함)", "Microsoft IIS (Windows Server 2025)"]).length, 2);

  const ngx = { name: "Nginx", currentVersion: "1.28.0" };
  const ui = { id: "u", extracted_versions: [{ product: "nginx-ui", affected: "2.3.2 미만", fixed: "2.3.3" }] };
  assert.equal(autoTargetVersion(ngx, [ui]), null);
  assert.equal(impactVerdict(ngx, ui).verdict, "unknown");
  assert.match(impactVerdict(ngx, ui).reason, /다른 제품\(nginx-ui\)/);
});

test("matcher: 이름이 비슷한 다른 제품만 나오는 공지는 일치로 보지 않음", () => {
  const spring = "Spring 제품 보안 업데이트 권고\no Spring Data MongoDB에서 발생하는 취약점\n | Spring for Apache Kafka | \n4.0.6 미만";
  assert.equal(techMatches(spring, { name: "MongoDB" }), false);
  assert.equal(techMatches(spring, { name: "Kafka" }), false);
  assert.equal(techMatches(spring + "\nMongoDB 8.0", { name: "MongoDB" }), true);
  assert.equal(techMatches("MongoDB 제품 보안 업데이트 권고\n※ 제조사 이슈 트래커(JIRA)를 기준으로 작성", { name: "Jira" }), false);
  assert.equal(techMatches("NGINX 제품 보안 업데이트 권고\nnginx-ui | 2.3.2 미만", { name: "Nginx" }), true);
  assert.equal(techMatches("WordPress Elementor 플러그인 보안 업데이트 권고\n본문", { name: "WordPress" }), true);
  assert.equal(techMatches("보안 업데이트 권고\nSecurity Update for SQL Server 2022", { name: "SQL Server 2022" }), true);
});

test("matcher: 회사명·한글·줄임말·띄어쓰기·버전이 붙은 이름도 같은 공지를 찾음", async () => {
  const { productRows } = await import("../src/versions.js");
  const cases = [
    ["Citrix 제품 보안 업데이트 권고", "NetScaler ADC", ["Citrix NetScaler ADC", "넷스케일러", "Citrix ADC", "NetScaler ADC"]],
    ["Apache Tomcat 보안 업데이트 권고", "Apache Tomcat", ["톰캣", "Tomcat 9", "아파치 톰캣", "ApacheTomcat"]],
    ["MS 12월 보안 위협에 따른 정기 보안 업데이트 권고", "Microsoft SQL Server 2019 for x64-based Systems (GDR)", ["MSSQL 2019", "MS SQL Server 2019", "SQL Server 2019 Standard"]],
    ["Fortinet 제품 보안 업데이트 권고", "FortiOS", ["Fortinet FortiOS", "FortiGate", "포티게이트"]],
    ["Palo Alto Networks 제품 보안 업데이트 권고", "PAN-OS 11.1", ["PAN-OS", "Palo Alto PAN-OS", "PANOS"]],
    ["Check Point 제품 보안 업데이트 권고", "Security Management Server", ["Check Point Management Server"]]
  ];
  for (const [title, product, names] of cases) for (const name of names) {
    assert.equal(techMatches(title + "\n" + product + " | 1.0", { name }), true, name);
    assert.equal(productRows({ name }, [{ product }], title).length, 1, name);
  }
  // 회사 이름만으로는 버전을 권하지 않고, 다른 회사의 같은 이름과 섞이지 않음
  assert.equal(productRows({ name: "Cisco" }, [{ product: "Cisco ISE" }], "Cisco 제품 보안 업데이트 권고").length, 0);
  assert.equal(techMatches("Palo Alto Networks 제품 보안 업데이트 권고\nPAN-OS", { name: "Juniper Networks" }), false);
});

test("versions: 뒷자리가 있는 버전도 끝까지 비교", async () => {
  const { compareVersions, versionsIn, autoTargetVersion, impactVerdict } = await import("../src/versions.js");
  const asc = [["14.1-73.20", "14.1-73.64"], ["11.1.4-h7", "11.1.4-h41"], ["1.1.1w", "1.1.1zk"], ["10.6p1", "10.6p2"], ["8.0 U3k", "8.0 U3m"], ["8.0 U3", "8.0 U3m"],
    ["R81.20 Take 99", "R81.20 Jumbo Hotfix Take 174"], ["7.2.1-69057-9", "7.2.1-69057-14"], ["22.7R2.4", "22.8R2.6"], ["8u511", "8u513"], ["8.2.0-rc0", "8.2.0"],
    ["3.3 Patch 9", "3.3 Patch 11"], ["2.90(AAHH.2)C0", "2.90(AAHH.3)C0"], ["11.0.0-M20", "11.0.0"], ["2.4.6-p15", "2.4.6-2026-jul"], ["R36 P4", "R36 P7"]];
  for (const [a, b] of asc) { assert.equal(compareVersions(a, b), -1, a + " < " + b); assert.equal(compareVersions(b, a), 1, b + " > " + a); }
  assert.deepEqual(versionsIn("12.2.3-12.2.15"), ["12.2.3", "12.2.15"]);
  const post = [{ id: "p", extracted_versions: [{ product: "NetScaler ADC", affected: "14.1-73.64 미만", fixed: "14.1-73.64 이상" }, { product: "NetScaler ADC", affected: "13.1-64.43 미만", fixed: "13.1-64.43 이상" }] }];
  assert.equal(autoTargetVersion({ name: "NetScaler ADC", currentVersion: "14.1-73.20" }, post).ver, "14.1-73.64");
  assert.equal(autoTargetVersion({ name: "NetScaler ADC", currentVersion: "14.1-73.64" }, post).patched, true);
  assert.equal(impactVerdict({ name: "NetScaler ADC", currentVersion: "13.1-60.1" }, post[0]).verdict, "vulnerable");
  // 취약점마다 해결 버전이 다르면 모두 해결되는 버전, 이미 핫픽스를 적용한 버전은 해당 없음
  const row = (product, affected, fixed) => ({ product, affected, fixed });
  const tc = [{ id: "t", extracted_versions: [row("Apache Tomcat", "10.1.24 이상 10.1.57 이하", "10.1.58 이상"), row("Apache Tomcat", "10.1.0-M1 이상 10.1.58 이하", "10.1.59 이상")] }];
  assert.equal(autoTargetVersion({ name: "Apache Tomcat", currentVersion: "10.1.30" }, tc).ver, "10.1.59");
  const pan = { id: "n", extracted_versions: [row("PAN-OS", "12.1.4-h12 미만", "12.1.4-h12 이상"), row("PAN-OS", "12.1.7-h8 미만", "12.1.7-h8 이상")] };
  assert.equal(impactVerdict({ name: "PAN-OS", currentVersion: "12.1.4-h12" }, pan).verdict, "safe");
  assert.equal(autoTargetVersion({ name: "PAN-OS", currentVersion: "12.1.4-h3" }, [pan]).ver, "12.1.4-h12");
  const vcf = { id: "v", extracted_versions: [row("SDDC Manager", "5.x", "5.2.5 이상")] };
  assert.equal(impactVerdict({ name: "SDDC Manager", currentVersion: "5.2.5" }, vcf).verdict, "safe");
  assert.equal(impactVerdict({ name: "SDDC Manager", currentVersion: "5.2.1" }, vcf).verdict, "vulnerable");
  const sql = [{ id: "s", extracted_versions: [{ product: "Microsoft SQL Server 2022 (GDR)", affected: "", fixed: "16.0.1230.4 (KB5136059)" }] }];
  assert.equal(autoTargetVersion({ name: "SQL Server 2019", currentVersion: "15.0.2000" }, sql), null);
});

test("달력에 없는 날짜는 받지 않고, 최근 7일은 오늘까지 7일", async () => {
  const { isDay } = await import("../src/systems.js");
  assert.equal(isDay("2026-12-24"), true);
  for (const bad of ["2026-02-30", "2026-99-99", "2026-12-24x", "", null]) assert.equal(isDay(bad), false);
  const { periodRange } = await import("../src/report.js");
  assert.deepEqual(periodRange("7", new Date(2026, 11, 24)), { from: "2026-12-18", to: "2026-12-24" });
});

test("하드웨어 모델명: 드라이버·운영체제 공지와 이어지고, 계열이 다른 버전을 권하지 않음", async () => {
  const { techMatches } = await import("../src/matcher.js");
  const { impactVerdict, productRows } = await import("../src/versions.js");
  const row = (product, affected, fixed) => ({ product, affected, fixed });
  const title = "NVIDIA 제품 보안 업데이트 권고";
  const extracted_versions = [
    row("GeForce, RTX/Quadro/NVS, Tesla (Linux)", "R615 615.71.09 이전 버전", "615.71.09"),
    row("vGPU Guest driver (Windows)", "vGPU 20.1(596.36) 이하", "vGPU 20.2(596.86)"),
    row("GeForce (Windows)", "R610 610.60 이전 버전", "610.60"),
    row("RTX/Quadro/NVS (Windows)", "R580 582.78 이전 버전", "582.78"),
    row("RTX/Quadro/NVS, Tesla (Windows)", "R595 596.86 이전 버전", "596.86"),
    row("RTX/Quadro/NVS, Tesla (Windows)", "R610 610.88 이전 버전", "610.88"),
    row("RTX/Quadro/NVS, Tesla (Windows)", "R615 616.92 이전 버전", "616.92")
  ];
  const text = `${title}\n${extracted_versions.map(v => `${v.product} |\n${v.affected} |\n${v.fixed}`).join("\n")}`;
  const t = (currentVersion, name = "NVIDIA T1000", aliases = []) => ({ name, aliases, currentVersion });
  assert.ok(techMatches(text, t("621.47")));
  assert.ok(techMatches(text, t("", "T1000", ["NVIDIA"])));
  assert.ok(!techMatches(text, t("", "NVIDIA Container Toolkit")));
  assert.ok(!techMatches("Cisco 제품 보안 업데이트 권고\nT1000", t("621.47")));
  const v = (cur, name) => { const r = impactVerdict(t(cur, name), { id: "p", title, extracted_versions }); return `${r.verdict} ${r.fixed}`.trim(); };
  assert.equal(v("621.47"), "safe");
  assert.equal(v("616.92"), "safe");
  assert.equal(v("596.90"), "safe");
  assert.equal(v("595.30"), "vulnerable 596.86");
  assert.equal(v("591.44"), "vulnerable 596.86");
  assert.equal(v("610.70"), "vulnerable 610.88");
  assert.equal(v("610.70", "GeForce RTX 3060"), "safe");
  assert.equal(v("581.10"), "vulnerable 582.78");
  assert.equal(v("32.0.15.9530"), "vulnerable 596.86");
  assert.equal(v("610.57.04"), "vulnerable 615.71.09");
  assert.equal(productRows(t("621.47"), extracted_versions, title).length, 1);
  assert.ok(techMatches("Palo Alto Networks 제품 보안 업데이트 권고\nPAN-OS 11.1 |", t("", "PA-220")));
  assert.ok(techMatches("Fortinet 제품 보안 업데이트 권고\nFortiOS |", t("", "FortiGate-100F")));
  assert.ok(!techMatches("Cisco 제품 보안 업데이트 권고\nCatalyst SD-WAN Manager |", t("", "Cisco Catalyst 9300")));
});
test("이름 확인: 이름을 바꾸면 지워지고, 화면 저장으로는 유지됨", async () => {
  const sys = await import("../src/systems.js");
  const before = sys.getSystems();
  sys.saveSystems([{ id: "s-n", name: "S", techs: [{ id: "t-n", name: "이름없는제품", currentVersion: "1.0" }] }]);
  sys.confirmName("s-n", "t-n");
  sys.saveSystems([{ id: "s-n", name: "S", techs: [{ id: "t-n", name: "이름없는제품", currentVersion: "1.1" }] }]);
  assert.equal(sys.getSystems()[0].techs[0].nameOk, "이름없는제품");
  sys.saveSystems([{ id: "s-n", name: "S", techs: [{ id: "t-n", name: "다른제품", currentVersion: "1.1" }] }]);
  assert.equal(sys.getSystems()[0].techs[0].nameOk, undefined);
  sys.replaceSystems(before);
});

test("versions: 실제 KISA 공지 표와 판정 대조 (kisa-cases.json)", async () => {
  const { impactVerdict } = await import("../src/versions.js");
  const cases = JSON.parse(fs.readFileSync(new URL("./kisa-cases.json", import.meta.url), "utf8"));
  const wrong = [];
  for (const c of cases) {
    const extracted_versions = c.rows.map(([cve, product, affected, fixed]) => ({ cve, product, affected, fixed }));
    for (const [currentVersion, want] of Object.entries(c.expect)) {
      const got = impactVerdict({ name: c.name, aliases: [], currentVersion }, { title: "", extracted_versions }).verdict;
      if (got !== want) wrong.push(`${c.notice} ${c.name} ${currentVersion}: ${got} (맞는 값 ${want})`);
    }
  }
  assert.deepEqual(wrong, []);
});

test("parseKisaHtml: 합친 칸(rowspan)이 있는 표도 줄마다 제품과 버전을 바르게 읽음", () => {
  const p = parseKisaHtml(`<div class="content_html"><table>
    <tr><th>취약점</th><th>제품명</th><th>영향받는 버전</th><th>해결 버전</th></tr>
    <tr><td rowspan="3">CVE-2025-40778</td><td colspan="1" rowspan="3">BIND 9</td><td>9.11.0 이상 ~ 9.16.50 이하</td><td rowspan="2">9.18.41</td></tr>
    <tr><td>9.18.0 이상 ~ 9.18.39 이하</td></tr>
    <tr><td>9.20.0 이상 ~ 9.20.13 이하</td><td>9.20.15</td></tr></table></div>`);
  assert.deepEqual(p.versions.map(v => [v.product, v.affected, v.fixed]), [
    ["BIND 9", "9.11.0 이상 ~ 9.16.50 이하", "9.18.41"], ["BIND 9", "9.18.0 이상 ~ 9.18.39 이하", "9.18.41"], ["BIND 9", "9.20.0 이상 ~ 9.20.13 이하", "9.20.15"]]);
});

test("notifier: 알림 메일에 시스템별 판정과 올릴 버전, 심각도", async () => {
  const { composeAlert } = await import("../src/notifier.js");
  const post = { title: "PHP 제품 보안 업데이트 권고", publishedAt: "2026-12-18T00:00:00.000Z", link: "https://www.boho.or.kr/x", content: "", cves: ["CVE-2026-1"],
    matches: [{ id: "php", name: "PHP" }],
    extracted_versions: ["8.3.38", "8.4.29"].map(v => ({ cve: "CVE-2026-1", product: `PHP ${v.slice(0, 3)}`, affected: `${v} 미만`, fixed: `${v} 이상` })) };
  const sys = (name, v) => ({ name, techs: [{ name: "PHP", currentVersion: v }, { name: "Nginx", currentVersion: "1.0.0" }] });
  const m = composeAlert(post, [sys("가", "8.3.20"), sys("나", "8.4.29"), sys("다", "")], new Map([["CVE-2026-1", { score: 9.8, version: "3.1" }]]));
  assert.equal(m.subject, "[Security Watch] [긴급] 업데이트 필요: PHP 8.3.38 - PHP 제품 보안 업데이트 권고");
  assert.match(m.text, /■ 업데이트 필요 1건\n- 가 \/ PHP: 8\.3\.20 → 8\.3\.38 이상/);
  assert.match(m.text, /■ 직접 확인 필요 1건\n- 다 \/ PHP: 버전 미입력/);
  assert.match(m.text, /■ 해당 없음 1건\n- 나 \/ PHP: 8\.4\.29/);
  assert.match(m.text, /게시일: 2026-12-18\n심각도: 긴급 \(CVSS 9\.8\)/);
  assert.ok(!m.text.includes("Nginx"));
  assert.match(composeAlert(post, [sys("나", "8.4.29")]).text, /심각도: 아직 공개된 점수가 없음/);
  assert.match(composeAlert(post, [sys("나", "8.4.29")]).subject, /해당 없음/);
});
