import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sw-alert-"));
process.env.SECURITY_WATCH_HOME = tmpDir;
process.env.SECRET_BACKEND = "aes";
process.env.NVD_LOOKUP = "true";

// 받은 메일을 모으는 시험용 메일 서버 (reject: 로그인 거절)
const mails = [];
let reject = false, logins = 0;
const smtp = net.createServer(s => {
  let buf = "", data = false;
  const w = (x) => s.write(x + "\r\n");
  w("220 test");
  s.on("error", () => {});
  s.on("data", d => {
    buf += d.toString("latin1");
    for (;;) {
      const end = buf.indexOf(data ? "\r\n.\r\n" : "\r\n");
      if (end < 0) return;
      const line = buf.slice(0, end);
      buf = buf.slice(end + (data ? 5 : 2));
      if (data) { mails.push(line); data = false; w("250 ok"); }
      else if (/^EHLO/i.test(line)) { w("250-test"); w("250 AUTH PLAIN"); }
      else if (/^AUTH/i.test(line)) { logins++; w(reject ? "535 rejected" : "235 ok"); }
      else if (/^DATA/i.test(line)) { data = true; w("354 go"); }
      else if (/^QUIT/i.test(line)) { w("221 bye"); s.end(); }
      else w("250 ok");
    }
  });
});
await new Promise(r => smtp.listen(0, "127.0.0.1", r));

const { initDb, insertPost, updatePostDetail, upsertCveScore, updateStatus, listMeta } = await import("../src/db.js");
const { saveMail } = await import("../src/settings.js");
const { saveSystems } = await import("../src/systems.js");
const { queueAlert, sendPendingAlerts, resetAlertRetry } = await import("../src/alerts.js");
await initDb();
saveSystems([{ id: "s", name: "예시 서버", techs: [{ id: "t", name: "PHP", aliases: [], currentVersion: "8.3.20" }] }]);
test.after(() => { smtp.close(); fs.rmSync(tmpDir, { recursive: true, force: true }); });

const MIN = 60000;
const PHP = [{ id: "php", name: "PHP" }];
const post = (id, more = {}) => insertPost({ id, title: `공지 ${id}`, link: "", publishedAt: "2026-12-24", content: "", matches: PHP,
  cves: [], extractedVersions: [], detailFetchedAt: "x", ...more });
const waiting = () => listMeta("alert_pending:").map(x => x[0].slice(14));

test("alerts: 메일을 설정하지 않았으면 쌓아 두지 않음", async () => {
  post("before");
  queueAlert("before");
  assert.deepEqual(waiting(), []);
  saveMail({ host: "127.0.0.1", port: smtp.address().port, user: "a@example.com", pass: "x", from: "a@example.com", to: "b@example.com" });
});

test("alerts: 실패하면 간격을 늘려 다시 보내고, 한 번만 보냄", async () => {
  const now = Date.now();
  post("a"); queueAlert("a");
  reject = true;
  assert.equal(await sendPendingAlerts(now), 0);
  assert.equal(logins, 1);
  await sendPendingAlerts(now + 4 * MIN);
  assert.equal(logins, 1, "5분이 지나기 전에는 다시 로그인하지 않음");
  await sendPendingAlerts(now + 6 * MIN);
  assert.equal(logins, 2);
  reject = false;
  await sendPendingAlerts(now + 12 * MIN);
  assert.equal(mails.length, 0, "두 번째 실패 뒤에는 10분을 기다림");
  assert.equal(await sendPendingAlerts(now + 17 * MIN), 1);
  assert.equal(mails.length, 1);
  assert.equal(await sendPendingAlerts(now + 30 * MIN), 0);
  assert.deepEqual(waiting(), []);
});

test("alerts: 메일 설정을 다시 저장하면 바로 다시 시도", async () => {
  const now = Date.now();
  post("b"); queueAlert("b");
  reject = true; await sendPendingAlerts(now); reject = false;
  assert.equal(await sendPendingAlerts(now + 1000), 0);
  resetAlertRetry();
  assert.equal(await sendPendingAlerts(now + 1000), 1);
});

test("alerts: 본문을 늦게 읽은 공지는 읽은 뒤 관련 있을 때만 보냄", async () => {
  const now = Date.now(), n = mails.length;
  for (const id of ["late", "other"]) { post(id, { matches: [], detailFetchedAt: null }); queueAlert(id); }
  assert.equal(await sendPendingAlerts(now + 60 * MIN), 0);
  updatePostDetail("late", { content: "PHP", cves: [], extractedVersions: [{ product: "PHP", affected: "8.3.38 미만", fixed: "8.3.38 이상" }], matches: PHP });
  updatePostDetail("other", { content: "x", cves: [], extractedVersions: [], matches: [] });
  assert.equal(await sendPendingAlerts(now + 61 * MIN), 1);
  assert.equal(mails.length, n + 1);
  assert.match(Buffer.from(mails.at(-1).split("\r\n\r\n")[1], "base64").toString("utf8"), /8\.3\.20 → 8\.3\.38 이상/);
  assert.deepEqual(waiting(), []);
});

test("alerts: 심각도 점수를 최대 10분 기다림", async () => {
  const now = Date.now();
  post("s1", { cves: ["CVE-2026-0001"] }); queueAlert("s1");
  post("s2", { cves: ["CVE-2026-0002"] }); queueAlert("s2");
  assert.equal(await sendPendingAlerts(now), 0);
  upsertCveScore("CVE-2026-0001", { score: 9.8, version: "3.1" });
  assert.equal(await sendPendingAlerts(now + MIN), 1);
  assert.equal(await sendPendingAlerts(now + 11 * MIN), 1, "점수가 없어도 10분 뒤에는 보냄");
});

test("alerts: 이미 처리한 공지와 사흘이 지난 알림은 보내지 않음", async () => {
  const now = Date.now();
  post("done"); queueAlert("done"); updateStatus("done", "조치 완료");
  assert.equal(await sendPendingAlerts(now), 0);
  post("old"); queueAlert("old");
  assert.equal(await sendPendingAlerts(now + 4 * 24 * 60 * MIN), 0);
  assert.deepEqual(waiting(), []);
});

/* 웹훅: PR #1(reikop)의 시험을 대기열 방식에 맞춤 */
const cards = [];
let hookStatus = 204, onCard = null;
const hook = http.createServer((req, res) => {
  let body = "";
  req.on("data", d => { body += d; });
  req.on("end", () => { cards.push({ path: req.url, ...JSON.parse(body) }); onCard?.(); res.writeHead(req.url === "/bad" ? 500 : hookStatus).end(); });
});
await new Promise(r => hook.listen(0, "127.0.0.1", r));
test.after(() => hook.close());
const hookUrl = (p) => `http://127.0.0.1:${hook.address().port}${p}`;
const mailOff = { host: "", user: "", from: "", to: "" };

test("webhook: 주소는 암호화해 저장하고 화면·백업에 넣지 않음, 잘못된 주소는 거절", async () => {
  const { mailPublic, webhookUrls } = await import("../src/settings.js");
  const { buildBackup } = await import("../src/backup.js");
  for (const bad of ["discord.com/api/webhooks/1/TOKEN", "http://example.com/TOKEN", "file:///TOKEN"]) {
    assert.throws(() => saveMail({ ...mailOff, webhook: bad }), e => /https/.test(e.message) && !e.message.includes("TOKEN"));
  }
  saveMail({ ...mailOff, webhook: hookUrl("/TOKEN") });
  assert.deepEqual(webhookUrls(), [hookUrl("/TOKEN")]);
  assert.ok(!fs.readFileSync(path.join(tmpDir, "data", "settings.json"), "utf8").includes("TOKEN"));
  assert.equal(mailPublic().webhook, true);
  assert.ok(!JSON.stringify(mailPublic()).includes("TOKEN"));
  assert.equal(JSON.stringify(buildBackup()).includes("webhook"), false);
  saveMail(mailOff);
  assert.equal(mailPublic().webhook, true, "칸을 비워 저장하면 그대로 둠");
});

test("webhook: 메일 없이도 카드를 보내고, 시스템 이름과 지금 버전은 넣지 않음", async () => {
  post("w1", { title: "PHP 보안 업데이트 권고", link: "https://www.boho.or.kr/x", content: "CVSS 9.8", cves: [],
    extractedVersions: [{ product: "PHP", affected: "8.3.38 미만", fixed: "8.3.38 이상" }] });
  queueAlert("w1");
  assert.equal(await sendPendingAlerts(), 1);
  assert.equal(cards.length, 1);
  const card = cards[0].embeds[0];
  assert.match(card.title, /PHP 보안 업데이트 권고/);
  assert.equal(card.url, "https://www.boho.or.kr/x");
  assert.equal(card.fields.find(f => f.name === "관련 기술").value, "- PHP: 8.3.38 이상으로 업데이트");
  assert.ok(!/예시 서버|8\.3\.20/.test(JSON.stringify(cards[0])));
  assert.equal(await sendPendingAlerts(), 0, "한 번만 보냄");
});

test("webhook: 실패해도 메일은 한 번만 가고, 웹훅만 다시 보냄", async () => {
  saveMail({ host: "127.0.0.1", port: smtp.address().port, user: "a@example.com", pass: "x", from: "a@example.com", to: "b@example.com" });
  const now = Date.now(), m = mails.length, c = cards.length;
  post("w2"); queueAlert("w2");
  hookStatus = 500;
  assert.equal(await sendPendingAlerts(now), 1);
  assert.equal(await sendPendingAlerts(now + MIN), 0);
  hookStatus = 204;
  assert.equal(await sendPendingAlerts(now + 6 * MIN), 1);
  assert.equal(mails.length, m + 1);
  assert.equal(cards.length, c + 2);
  // 거꾸로 메일이 실패해도 웹훅은 바로 감
  post("w3"); queueAlert("w3");
  reject = true;
  assert.equal(await sendPendingAlerts(now), 1);
  reject = false;
  assert.equal(cards.length, c + 3);
  resetAlertRetry();
  assert.equal(await sendPendingAlerts(now), 1);
  assert.equal(mails.length, m + 2);
  assert.equal(cards.length, c + 3);
});

test("webhook: 여러 곳 중 실패한 곳에만 다시 보내고, 끄면 보내지 않음", async () => {
  const now = Date.now();
  saveMail({ ...mailOff, webhook: `${hookUrl("/a")}, ${hookUrl("/bad")}` });
  cards.length = 0;
  post("w4"); queueAlert("w4");
  assert.equal(await sendPendingAlerts(now), 0);
  assert.equal(await sendPendingAlerts(now + 6 * MIN), 0);
  assert.deepEqual(cards.map(x => x.path), ["/a", "/bad", "/bad"]);
  saveMail({ ...mailOff, webhookOff: true });
  post("w5"); queueAlert("w5");
  assert.equal(await sendPendingAlerts(now + 60 * MIN), 0);
  assert.equal(cards.length, 3);
});

test("webhook: 이미 보낸 공지가 다시 대기열에 들어와도(공용 폴더에서 다른 PC가 늦게 저장) 또 보내지 않음", async () => {
  updateStatus("w4", "조치 완료"); resetAlertRetry(); // 앞 시험에서 남은 것
  saveMail({ ...mailOff, webhook: hookUrl("/a") });
  cards.length = 0;
  post("w6"); queueAlert("w6");
  assert.equal(await sendPendingAlerts(), 1);
  queueAlert("w6");
  assert.equal(await sendPendingAlerts(), 0);
  assert.equal(cards.length, 1);
  assert.deepEqual(listMeta("webhook_pending:"), []);
});

test("webhook: 여러 건을 보내는 중에 꺼져도 이미 보낸 것은 파일에 남음", async () => {
  const SQL = await (await import("sql.js")).default();
  post("w7"); post("w8"); queueAlert("w7"); queueAlert("w8");
  let left = null;
  onCard = () => { // 두 번째 카드를 받는 순간의 DB 파일
    if (cards.length < 3) return;
    const d = new SQL.Database(fs.readFileSync(path.join(tmpDir, "data", "security-watch.sqlite")));
    left = d.exec("SELECT COUNT(*) FROM app_meta WHERE key LIKE 'webhook_pending:%'")[0].values[0][0];
    d.close();
  };
  assert.equal(await sendPendingAlerts(), 2);
  onCard = null;
  assert.equal(left, 1);
});

test("webhook: 풀 수 없는 주소는 켜짐 대신 이유를 알려 주고, 이상한 원문 주소는 고쳐 보냄", async () => {
  const { mailPublic, updateSettings } = await import("../src/settings.js");
  const { webhookCard } = await import("../src/notifier.js");
  assert.equal(webhookCard({ title: "x", link: "https://a.example/한글 b", matches: [] }, []).url, "https://a.example/%ED%95%9C%EA%B8%80%20b");
  assert.equal(webhookCard({ title: "x", link: "https://", matches: [] }, []).url, undefined);
  assert.equal(mailPublic().webhookError, "");
  updateSettings({ webhook: { urlEnc: "aes:AAAA:AAAA:AAAA" } });
  assert.match(mailPublic().webhookError, /다시 입력/);
  updateSettings({ webhook: {} });
});
