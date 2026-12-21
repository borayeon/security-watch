import Parser from "rss-parser";
import crypto from "node:crypto";
import { hasPost, hasNttId, insertPost, updateNotified, getMeta, setMeta, listPostsNeedingDetail, updatePostDetail, listMsrcPending, setExtractedVersions } from "./db.js";
import { matchTechnologies } from "./matcher.js";
import { sendAlert } from "./notifier.js";
import { fetchKisaDetail, parseKisaList } from "./kisaParser.js";
import { isMsMonthlyBulletin, msrcMonthId, fetchMsrcRows } from "./msrc.js";

const UA = "Security-Watch/1.0 (+internal security monitoring)";
const parser = new Parser({ timeout: 20000, headers: { "User-Agent": UA } });
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const nttOf = (link = "") => (String(link).match(/nttId=(\d+)/i) || [])[1] || "";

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

// MS 정기 보안 업데이트 공지에 MSRC 빌드 번호(SQL Server 등) 보강
// KISA 공지에는 KB·빌드 번호가 없어 '업데이트할 버전'을 계산할 수 없기 때문
// MSRC 문서가 커서(달마다 수십 MB) 한 번에 몇 건씩만, 공지마다 한 번만 확인
export async function enrichMsrc({ limit = 3, maxAgeDays = 400 } = {}) {
  const cutoff = new Date(Date.now() - maxAgeDays * 86400000).toISOString().slice(0, 10);
  let enriched = 0, tried = 0;
  for (const row of listMsrcPending()) {
    const monthId = isMsMonthlyBulletin(row.title) ? msrcMonthId(row) : "";
    if (!monthId || String(row.published_at || "").slice(0, 10) < cutoff) {
      setMeta(`msrc_checked:${row.id}`, "skip");
      continue;
    }
    if (tried >= limit) break;
    tried++;
    let rows;
    try { rows = await fetchMsrcRows(monthId); }
    catch (err) { console.warn(`[MSRC] ${monthId} 조회 실패: ${err.message}`); continue; }
    if (rows?.length) {
      let prev = [];
      try { prev = JSON.parse(row.extracted_versions || "[]"); } catch {}
      setExtractedVersions(row.id, [...prev.filter(v => v.source !== "msrc"), ...rows]);
      enriched++;
    }
    setMeta(`msrc_checked:${row.id}`, `${monthId}:${rows?.length || 0}`);
  }
  if (tried) console.log(`[MSRC] 정기 업데이트 공지 ${tried}건 확인 / 빌드 번호 보강 ${enriched}건`);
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
    if (hasPost(id) || hasNttId(nttOf(link))) continue;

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
  try { await enrichMsrc(); } catch (err) { console.warn(`[MSRC] 보강 생략: ${err.message}`); }
  console.log(`[RSS] 완료: 신규 ${inserted}건 / 상세 보강 ${enriched}건 / 키워드 일치 ${matched}건 / 메일 ${notified}건`);
  return { inserted, enriched, matched, notified, feedTitle: feed.title || "KISA 보안공지" };
}

// 지난 공지 가져오기: RSS에는 최신 10건만 있어서, 설치 전에 올라온 공지는 게시판 목록에서 직접 가져옴
// - days: 게시일 기준 최근 며칠까지 / keyword: 제목 검색어 (새 기술 등록 시 해당 기술 공지만)
// - 지난 공지라 메일 알림은 보내지 않음
export async function backfillKisa({ days = 90, maxPages = 20, keyword = "" } = {}) {
  const cutoff = new Date(Date.now() - days * 86400000).toISOString().slice(0, 10);
  const seen = new Set();
  let inserted = 0, matched = 0, pages = 0;
  for (let p = 1; p <= maxPages; p++) {
    const url = `https://www.boho.or.kr/kr/bbs/list.do?bbsId=B0000133&menuNo=205020&pageIndex=${p}` +
      (keyword ? `&searchCnd=1&searchWrd=${encodeURIComponent(keyword)}` : "");
    const res = await fetch(url, { headers: { "User-Agent": UA }, signal: AbortSignal.timeout(10000) });
    if (!res.ok) throw new Error(`게시판 목록 조회 실패 (HTTP ${res.status})`);
    const rows = parseKisaList(await res.text());
    pages++;
    const inRange = rows.filter(r => !r.pinned && r.date && r.date >= cutoff);
    for (const r of rows) {
      if (seen.has(r.nttId) || !r.date || r.date < cutoff) continue;
      seen.add(r.nttId);
      if (hasNttId(r.nttId)) continue;
      const link = `https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&menuNo=205020&nttId=${r.nttId}`;
      const detail = await safeFetchDetail(link);
      const content = detail?.content || "";
      const matches = matchTechnologies(r.title, content);
      // RSS guid와 같은 형식으로 id를 만들어 나중에 RSS로 다시 들어와도 중복되지 않게 함
      const id = stableId({ guid: `https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&menuNo=&nttId=${r.nttId}` });
      insertPost({
        id, title: r.title, link, publishedAt: r.date, content, matches,
        relevance: matches.length ? "matched" : "unmatched",
        cves: detail?.cves || [], extractedVersions: detail?.versions || [],
        detailFetchedAt: detail ? new Date().toISOString() : null
      });
      inserted++;
      if (matches.length) matched++;
      await sleep(300);
    }
    // 고정 글을 빼고 기간 안의 글이 없으면 (더 지난 페이지) 중단
    if (!rows.length || !inRange.length) break;
  }
  console.log(`[BACKFILL] ${keyword ? `'${keyword}' ` : ""}최근 ${days}일: 신규 ${inserted}건 / 키워드 일치 ${matched}건 (${pages}페이지)`);
  return { inserted, matched, pages, days, keyword };
}
