import Parser from "rss-parser";
import crypto from "node:crypto";
import { hasPost, insertPost, updateNotified, getMeta, setMeta, listPostsNeedingDetail, updatePostDetail } from "./db.js";
import { matchTechnologies } from "./matcher.js";
import { sendAlert } from "./notifier.js";
import { fetchKisaDetail } from "./kisaParser.js";

const parser = new Parser({
  timeout: 20000,
  headers: { "User-Agent": "Security-Watch/1.0 (+internal security monitoring)" }
});

function clean(value = "") {
  return String(value).replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
}
function stableId(item) {
  const source = item.guid || item.id || String(item.link || "").trim() || `${item.title}|${item.pubDate}`;
  return crypto.createHash("sha256").update(String(source)).digest("hex");
}

async function safeFetchDetail(link) {
  try { return await fetchKisaDetail(link); }
  catch (err) { console.warn(`[RSS] 상세 조회 생략 (${link}): ${err.message}`); return null; }
}

// 상세 본문이 아직 없는 기존 공지 보강
async function backfillDetails() {
  const pending = listPostsNeedingDetail(15);
  let enriched = 0;
  for (const row of pending) {
    const cleanLink = String(row.link || "").trim();
    const detail = await safeFetchDetail(cleanLink);
    if (!detail) continue;
    const content = detail.content || row.content || "";
    const matches = matchTechnologies(row.title, content);
    updatePostDetail(row.id, {
      link: cleanLink, content, cves: detail.cves, extractedVersions: detail.versions, matches
    });
    enriched++;
  }
  return enriched;
}

export async function collectKisa({ forceNotifyExisting = false } = {}) {
  const feedUrl = process.env.KISA_RSS_URL ||
    "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133";
  console.log(`[RSS] 수집 시작: ${new Date().toLocaleString("ko-KR")}`);
  const feed = await parser.parseURL(feedUrl);
  let inserted = 0, matched = 0, notified = 0;

  const firstRun = getMeta("initial_import_done") !== "true";
  for (const item of feed.items || []) {
    const title = clean(item.title || "(제목 없음)");
    const link = String(item.link || "").trim();
    let content = clean(item.contentSnippet || item.content || item.summary || "");
    const id = stableId(item);
    if (hasPost(id)) continue;

    const detail = await safeFetchDetail(link);
    if (detail?.content) content = detail.content;

    const matches = matchTechnologies(title, content);
    const post = {
      id, title, link,
      publishedAt: item.isoDate || item.pubDate || "",
      content, matches,
      relevance: matches.length ? "matched" : "unmatched",
      cves: detail?.cves || [],
      extractedVersions: detail?.versions || [],
      detailFetchedAt: detail ? new Date().toISOString() : null
    };
    insertPost(post);
    inserted++;
    if (matches.length) {
      matched++;
      const shouldNotify = !firstRun || forceNotifyExisting ||
        String(process.env.NOTIFY_EXISTING_ON_FIRST_RUN).toLowerCase() === "true";
      if (shouldNotify) {
        try {
          const sent = await sendAlert(post);
          if (sent) { updateNotified(id); notified++; }
        } catch (error) {
          console.error(`[MAIL] 발송 실패: ${error.message}`);
        }
      }
    }
  }
  if (firstRun) setMeta("initial_import_done", "true");
  const enriched = await backfillDetails();
  console.log(`[RSS] 완료: 신규 ${inserted}건 / 상세 보강 ${enriched}건 / 키워드 일치 ${matched}건 / 메일 ${notified}건`);
  return { inserted, enriched, matched, notified, feedTitle: feed.title || "KISA 보안공지" };
}
