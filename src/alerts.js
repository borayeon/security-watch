// 새 공지 알림 메일의 대기열: 수집할 때 넣고, 보낸 뒤에 뺌 (DB에 저장하므로 껐다 켜도 이어짐)
// - 심각도 점수와 본문을 확인할 시간을 잠깐 주고(최대 10분), 발송에 실패하면 간격을 늘려 가며 다시 보냄
// - 공용 모드에서는 어느 PC가 수집했든 메일 담당 PC가 보냄
import { getMeta, setMeta, deleteMeta, listMeta, getAlertPost, updateNotified, unscoredCves, saveDb } from "./db.js";
import { mailConfigured, isMailSender, sharedSettingsInfo } from "./settings.js";
import { sharedMode } from "./shared.js";
import { sendAlert } from "./notifier.js";

const PREFIX = "alert_pending:";
const RETRY = "alert_retry"; // { n: 연속 실패 횟수, next: 다음 시도 시각 }
const WAIT_MS = Number(process.env.ALERT_WAIT_MS ?? 10 * 60000);
const KEEP_MS = 3 * 86400000; // 사흘 안에 보내지 못한 알림은 포기 (화면에는 그대로 있음)
const MINUTE = 60000;

export function queueAlert(postId) {
  const on = sharedMode ? !!sharedSettingsInfo().mailSender : mailConfigured();
  if (on) setMeta(PREFIX + postId, new Date().toISOString());
}

// 메일 설정을 다시 저장했으면 기다리지 않고 바로 다시 시도
export function resetAlertRetry() { if (getMeta(RETRY)) { deleteMeta(RETRY); saveDb(); } }

const nvdOff = () => String(process.env.NVD_LOOKUP || "true").toLowerCase() === "false";
let sending = false;
export async function sendPendingAlerts(now = Date.now()) {
  if (sending || !mailConfigured() || !isMailSender()) return 0;
  const queue = listMeta(PREFIX);
  if (!queue.length) return 0;
  let retry = {};
  try { retry = JSON.parse(getMeta(RETRY) || "{}"); } catch {}
  if (retry.next > now) return 0;
  sending = true;
  let sent = 0;
  try {
    for (const [key, at] of queue) {
      const post = getAlertPost(key.slice(PREFIX.length));
      const age = now - Date.parse(at);
      const drop = !post || post.notified || post.status !== "미확인" || !(age < KEEP_MS) || (post.detailed && !post.matches.length);
      if (drop) { deleteMeta(key); continue; }
      if (!post.matches.length) continue; // 본문을 아직 못 읽음: 읽은 뒤에 판단
      if (age < WAIT_MS && (!post.detailed || (!nvdOff() && unscoredCves(post.cves).length))) continue;
      try { await sendAlert(post); }
      catch (err) {
        const n = (retry.n || 0) + 1;
        const min = Math.min(360, 5 * 2 ** (n - 1)); // 5분, 10분, 20분 … 최대 6시간 (잘못된 비밀번호로 계속 로그인하지 않게)
        setMeta(RETRY, JSON.stringify({ n, next: now + min * MINUTE }));
        console.error(`[MAIL] 발송 실패, ${min}분 뒤 다시 보냅니다: ${err.message}`);
        break;
      }
      updateNotified(post.id);
      deleteMeta(key);
      if (retry.n) { resetAlertRetry(); retry = {}; }
      sent++;
    }
  } finally { sending = false; saveDb(); }
  return sent;
}
