const ALLOWED_HOSTS = new Set(["www.boho.or.kr", "boho.or.kr"]);

export function decodeEntities(s = "") {
  return s
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)));
}

function stripTags(html = "", keepLines = false) {
  let s = String(html)
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ");
  if (keepLines) {
    s = s
      .replace(/<\/(td|th)>/gi, " | ")
      .replace(/<(br|\/p|\/div|\/tr|\/li|\/h[1-6])[^>]*>/gi, "\n");
  }
  s = decodeEntities(s.replace(/<[^>]*>/g, " "));
  return keepLines
    ? s.replace(/[ \t]+/g, " ").replace(/\n[ \t]+/g, "\n").replace(/\n{3,}/g, "\n\n").trim()
    : s.replace(/\s+/g, " ").trim();
}

// <div class="content_html"> 또는 <div class="stacks-scope"> 내부 본문만 추출
function extractContentBlock(html) {
  const start = html.indexOf('<div class="content_html">');
  const alt = start >= 0 ? start : html.indexOf('<div class="stacks-scope">');
  if (alt < 0) return html;
  let depth = 0;
  const tagRe = /<\/?div\b[^>]*>/gi;
  tagRe.lastIndex = alt;
  for (let m; (m = tagRe.exec(html)); ) {
    if (m[0].startsWith("</")) depth--;
    else if (!m[0].endsWith("/>")) depth++;
    if (depth === 0) return html.slice(alt, tagRe.lastIndex);
  }
  return html.slice(alt, alt + 30000);
}

// KISA 권고 표에서 영향 버전 / 해결 버전 추출
function extractTables(blockHtml) {
  const rows = [];
  const tableRe = /<table\b[\s\S]*?<\/table>/gi;
  for (const [table] of blockHtml.matchAll(tableRe)) {
    const trs = [...table.matchAll(/<tr\b[\s\S]*?<\/tr>/gi)].map(m =>
      [...m[0].matchAll(/<(th|td)\b[^>]*>([\s\S]*?)<\/\1>/gi)].map(c => stripTags(c[2]))
    );
    if (trs.length < 2) continue;
    const head = trs[0].map(h => h.replace(/\s+/g, ""));
    const col = (re) => head.findIndex(h => re.test(h));
    const iCve = col(/취약점|cve/i);
    const iProd = col(/제품|소프트웨어|대상/i);
    const iAff = col(/영향.*버전|취약.*버전|affected/i);
    const iFix = col(/해결|패치|조치|최신|fixed/i);
    if (iAff < 0 && iFix < 0) continue;
    for (const r of trs.slice(1)) {
      const item = {
        cve: iCve >= 0 ? (r[iCve] || "") : "",
        product: iProd >= 0 ? (r[iProd] || "") : "",
        affected: iAff >= 0 ? (r[iAff] || "") : "",
        fixed: iFix >= 0 ? (r[iFix] || "") : ""
      };
      if (item.product || item.fixed || item.affected) rows.push(item);
      if (rows.length >= 40) return rows;
    }
  }
  return rows;
}

export function parseKisaHtml(html) {
  const block = extractContentBlock(html);
  const content = stripTags(block, true).slice(0, 12000);
  const cves = [...new Set((block.match(/CVE-\d{4}-\d{4,7}/gi) || []).map(x => x.toUpperCase()))];
  const versions = extractTables(block);
  return { content, cves, versions };
}

export async function fetchKisaDetail(rawUrl) {
  const urlStr = String(rawUrl || "").trim();
  if (!urlStr) return null;
  let parsed;
  try { parsed = new URL(urlStr); } catch { return null; }
  if (parsed.protocol !== "https:" || !ALLOWED_HOSTS.has(parsed.hostname)) return null;

  const res = await fetch(parsed.toString(), {
    headers: { "User-Agent": "Security-Watch/1.0 (+internal security monitoring)" },
    signal: AbortSignal.timeout(10000)
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  if (res.url) {
    const finalUrl = new URL(res.url);
    if (finalUrl.protocol !== "https:" || !ALLOWED_HOSTS.has(finalUrl.hostname)) {
      throw new Error("허용되지 않은 리다이렉트 대상입니다.");
    }
  }
  return parseKisaHtml(await res.text());
}
