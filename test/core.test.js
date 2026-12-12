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
  const hlMatch = appSrc.match(/function highlight\(text, terms\) \{[\s\S]*?\n\}/);
  assert.ok(escMatch && hlMatch);
  const ctx = vm.createContext({});
  vm.runInContext(`${escMatch[0]}\n${hlMatch[0]}`, ctx);

  assert.equal(ctx.highlight("A & B", ["amp"]), "A &amp; B");
  assert.equal(ctx.highlight("test mark", ["test", "mark"]), "<mark>test</mark> <mark>mark</mark>");
  assert.equal(ctx.highlight("<script>alert(1)</script>", ["script"]), "&lt;<mark>script</mark>&gt;alert(1)&lt;/<mark>script</mark>&gt;");
});
