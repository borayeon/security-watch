import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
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
