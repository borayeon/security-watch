// 새 공지 알림(메일, 웹훅)의 대기열: 수집할 때 넣고, 보낸 뒤에 뺌 (DB에 저장하므로 껐다 켜도 이어짐)
// - 메일과 웹훅은 대기열과 재시도가 따로라서, 한쪽이 실패해도 다른 쪽은 제때 한 번만 감
// - 심각도 점수와 본문을 확인할 시간을 잠깐 주고(최대 10분), 발송에 실패하면 간격을 늘려 가며 다시 보냄
// - 공용 모드에서는 어느 PC가 수집했든 알림 담당 PC가 보냄
import { getMeta, setMeta, deleteMeta, listMeta, getAlertPost, updateNotified, unscoredCves, saveDb } from "./db.js";
import { mailConfigured, webhookConfigured, isMailSender, sharedSettingsInfo } from "./settings.js";
import { sharedMode } from "./shared.js";
import { sendAlert, sendWebhookAlert } from "./notifier.js";

// retry: { n: 연속 실패 횟수, next: 다음 시도 시각 }
const MAIL = { label: "MAIL", prefix: "alert_pending:", retry: "alert_retry", on: mailConfigured, send: sendAlert };
const WEBHOOK = { label: "WEBHOOK", prefix: "webhook_pending:", retry: "webhook_retry", on: webhookConfigured, send: sendWebhookAlert };
const HOOK_SENT = "webhook_sent:"; // 웹훅으로 보낸 공지. 공용 폴더에서 다른 PC가 늦게 다시 넣어도 또 보내지 않게 (메일은 posts.notified_at)
const WAIT_MS = Number(process.env.ALERT_WAIT_MS ?? 10 * 60000);
const KEEP_MS = 3 * 86400000; // 사흘 안에 보내지 못한 알림은 포기 (화면에는 그대로 있음)
const MINUTE = 60000;

export function queueAlert(postId) {
  const info = sharedMode ? sharedSettingsInfo() : null;
  const at = new Date().toISOString();
  if (info ? info.mailSender : mailConfigured()) setMeta(MAIL.prefix + postId, at);
  if (info ? info.mailSender && info.webhookOn : webhookConfigured()) setMeta(WEBHOOK.prefix + postId, at);
}

// 설정을 다시 저장했으면 기다리지 않고 바로 다시 시도
export function resetAlertRetry(channels = [MAIL, WEBHOOK]) {
  for (const c of channels) if (getMeta(c.retry)) { deleteMeta(c.retry); saveDb(); }
}

const nvdOff = () => String(process.env.NVD_LOOKUP || "true").toLowerCase() === "false";
let sending = false;
export async function sendPendingAlerts(now = Date.now()) {
  if (sending || !isMailSender()) return 0;
  sending = true;
  try { return await sendQueue(MAIL, now) + await sendQueue(WEBHOOK, now); }
  finally { sending = false; }
}
async function sendQueue(channel, now) {
  const queue = listMeta(channel.prefix);
  if (!queue.length) return 0;
  if (!channel.on()) { // 꺼 둔 동안 쌓인 것은 기한이 지나면 치움
    const old = queue.filter(([, v]) => !(now - Date.parse(v.split("|")[0]) < KEEP_MS));
    for (const [key] of old) deleteMeta(key);
    if (old.length) saveDb();
    return 0;
  }
  if (channel === WEBHOOK) for (const [key, at] of listMeta(HOOK_SENT)) if (!(now - Date.parse(at) < 2 * KEEP_MS)) deleteMeta(key);
  let retry = {};
  try { retry = JSON.parse(getMeta(channel.retry) || "{}"); } catch {}
  if (retry.next > now) return 0;
  let sent = 0;
  try {
    for (const [key, value] of queue) {
      // 웹훅이 여러 곳이면 이미 보낸 곳을 시각 뒤에 적어 두고, 다시 보낼 때 뺌
      const [at, ...done] = value.split("|");
      const post = getAlertPost(key.slice(channel.prefix.length));
      const age = now - Date.parse(at);
      const already = post && (channel === MAIL ? post.notified : getMeta(HOOK_SENT + post.id));
      const drop = !post || already || post.status !== "미확인" || !(age < KEEP_MS) || (post.detailed && !post.matches.length);
      if (drop) { deleteMeta(key); continue; }
      if (!post.matches.length) continue; // 본문을 아직 못 읽음: 읽은 뒤에 판단
      if (age < WAIT_MS && (!post.detailed || (!nvdOff() && unscoredCves(post.cves).length))) continue;
      const before = done.length;
      try { await channel.send(post, done); }
      catch (err) {
        if (done.length > before) setMeta(key, [at, ...done].join("|"));
        const n = (retry.n || 0) + 1;
        const min = Math.min(360, 5 * 2 ** (n - 1)); // 5분, 10분, 20분 … 최대 6시간 (잘못된 비밀번호로 계속 로그인하지 않게)
        setMeta(channel.retry, JSON.stringify({ n, next: now + min * MINUTE }));
        console.error(`[${channel.label}] 발송 실패, ${min}분 뒤 다시 보냅니다: ${err.message}`);
        break;
      }
      deleteMeta(key);
      if (channel === MAIL) updateNotified(post.id);
      else setMeta(HOOK_SENT + post.id, new Date(now).toISOString()); // 둘 다 바로 저장까지 함
      if (retry.n) { resetAlertRetry([channel]); retry = {}; }
      sent++;
    }
  } finally { saveDb(); }
  return sent;
}
