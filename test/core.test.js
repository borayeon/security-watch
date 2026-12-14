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
  assert.deepEqual(autoTargetVersion(pg, posts), { ver: "16.5", post: "b" });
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
