// 보안공지 심각도 분류
// 우선순위: NVD CVSS 점수 > KISA 본문에 적힌 CVSS 점수 > 키워드 추정
import { getCveScores, upsertCveScore, listCvesWithoutScore, listPostsForSeverity, updatePostSeverities, saveDb } from "./db.js";

export const LEVELS = [
  { key: "critical", label: "긴급", min: 9.0, rank: 4 },
  { key: "high", label: "높음", min: 7.0, rank: 3 },
  { key: "medium", label: "중간", min: 4.0, rank: 2 },
  { key: "low", label: "낮음", min: 0.1, rank: 1 }
];
const BY_KEY = new Map(LEVELS.map(l => [l.key, l]));
export const severityRank = (key) => BY_KEY.get(key)?.rank || 0;
export const severityLabel = (key) => BY_KEY.get(key)?.label || "미분류";

export function levelFromScore(score) {
  const n = Number(score);
  if (!Number.isFinite(n) || n <= 0) return "";
  return (LEVELS.find(l => n >= l.min) || LEVELS[LEVELS.length - 1]).key;
}

const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;

// KISA 상세 본문에 "CVSS 9.8", "CVSS v3.1 점수: 8.8" 처럼 적힌 점수 중 최댓값
export function extractCvssFromText(text = "") {
  let max = 0;
  const src = String(text);
  for (const m of src.matchAll(/CVSS/gi)) {
    // "CVSS v3.1", "CVSS 3.1 버전" 같은 버전 표기는 제외하고 뒤에 나오는 첫 점수를 사용
    const win = src.slice(m.index + 4, m.index + 48).split("\n")[0]
      .replace(/(?:v|ver\.?|version)\s*\d(?:\.\d)?/gi, " ")
      .replace(/\d(?:\.\d)?\s*(?:버전|기준)/g, " ");
    const n = Number(win.match(/(?:^|[^\d.])(\d{1,2}\.\d)(?![\d.])/)?.[1]);
    if (n > 0 && n <= 10 && n > max) max = n;
  }
  return max;
}

// CVSS 정보가 전혀 없을 때 취약점 유형 키워드로 추정 (보수적으로 '높음'까지만 추정)
const KEYWORD_RULES = [
  { key: "high", re: /원격\s*코드\s*실행|임의\s*코드\s*실행|원격\s*명령\s*실행|remote\s*code\s*execution|\bRCE\b/i, reason: "원격 코드 실행" },
  { key: "high", re: /권한\s*상승|권한\s*탈취|인증\s*우회|privilege\s*escalation|authentication\s*bypass/i, reason: "권한 상승·인증 우회" },
  { key: "medium", re: /서비스\s*거부|정보\s*(?:노출|유출|탈취)|크로스\s*사이트|SQL\s*인젝션|경로\s*조작|\bDoS\b|\bXSS\b|information\s*disclosure/i, reason: "서비스 거부·정보 노출 등" }
];
export function estimateFromKeywords(text = "") {
  for (const r of KEYWORD_RULES) if (r.re.test(text)) return { key: r.key, reason: r.reason };
  return null;
}

// 공지 1건의 심각도 계산
export function computeSeverity(post, scores = new Map()) {
  const cves = Array.isArray(post.cves) ? post.cves : [];
  let best = null;
  for (const cve of cves) {
    const s = scores.get(cve);
    if (s && Number(s.score) > 0 && (!best || s.score > best.score)) best = { ...s, cve };
  }
  if (best) {
    return { severity: levelFromScore(best.score), score: best.score, source: "nvd",
      detail: `${best.cve} CVSS ${best.version || ""} ${best.score}`.replace(/\s+/g, " ").trim() };
  }
  const text = `${post.title || ""}\n${post.content || ""}`;
  const kisaScore = extractCvssFromText(post.content || "");
  if (kisaScore) {
    return { severity: levelFromScore(kisaScore), score: kisaScore, source: "kisa", detail: `KISA 본문 CVSS ${kisaScore}` };
  }
  const est = estimateFromKeywords(text);
  if (est) return { severity: est.key, score: null, source: "keyword", detail: `키워드 추정: ${est.reason}` };
  return { severity: "", score: null, source: "", detail: "" };
}

// 저장된 모든 공지의 심각도를 다시 계산
export function recomputeSeverities() {
  const posts = listPostsForSeverity();
  const allCves = [...new Set(posts.flatMap(p => p.cves))];
  const scores = getCveScores(allCves);
  return updatePostSeverities(posts.map(p => ({ id: p.id, ...computeSeverity(p, scores) })));
}

/* ───────── NVD 조회 ───────── */
const NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";

// NVD 응답에서 대표 CVSS 점수 선택 (v4.0 > v3.1 > v3.0 > v2, NVD 자체 평가 우선)
export function pickCvss(nvdJson) {
  const metrics = nvdJson?.vulnerabilities?.[0]?.cve?.metrics || {};
  const order = [["cvssMetricV40", "4.0"], ["cvssMetricV31", "3.1"], ["cvssMetricV30", "3.0"], ["cvssMetricV2", "2.0"]];
  for (const [field, version] of order) {
    const list = Array.isArray(metrics[field]) ? metrics[field] : [];
    if (!list.length) continue;
    const m = list.find(x => x.type === "Primary") || list[0];
    const score = Number(m?.cvssData?.baseScore);
    if (Number.isFinite(score) && score > 0) {
      return { score, version, vector: String(m.cvssData.vectorString || "").slice(0, 200) };
    }
  }
  return null;
}

export async function fetchNvdScore(cve, { fetchImpl = fetch, apiKey = process.env.NVD_API_KEY } = {}) {
  if (!CVE_RE.test(cve)) return null;
  const url = `${NVD_URL}?cveId=${encodeURIComponent(cve)}`;
  const res = await fetchImpl(url, {
    headers: { "User-Agent": "Security-Watch/1.0", ...(apiKey ? { apiKey } : {}) },
    signal: AbortSignal.timeout(15000)
  });
  if (res.status === 403 || res.status === 429) throw new Error(`NVD 요청 제한 (HTTP ${res.status})`);
  if (!res.ok) throw new Error(`NVD HTTP ${res.status}`);
  return pickCvss(await res.json()) || { score: null, version: "", vector: "" };
}

const sleep = (ms) => new Promise(r => setTimeout(r, ms));
let enriching = false;
export const isEnriching = () => enriching;

// 점수가 없는 CVE를 NVD에서 조회해 캐시하고 공지 심각도를 다시 계산
// NVD 공개 API 제한(키 없이 30초에 5회)에 맞춰 천천히 조회
export async function enrichCveScores({ limit = 40, fetchImpl = fetch, delayMs } = {}) {
  if (enriching) return { skipped: true };
  if (String(process.env.NVD_LOOKUP || "true").toLowerCase() === "false") {
    return { fetched: 0, updated: recomputeSeverities(), disabled: true };
  }
  enriching = true;
  let fetched = 0, failed = 0;
  const wait = delayMs ?? (process.env.NVD_API_KEY ? 700 : 6500);
  try {
    const targets = listCvesWithoutScore(limit);
    for (let i = 0; i < targets.length; i++) {
      const cve = targets[i];
      try {
        const r = await fetchNvdScore(cve, { fetchImpl });
        if (r) {
          upsertCveScore(cve, { ...r, severity: levelFromScore(r.score) }, false);
          fetched++;
          if (fetched % 10 === 0) saveDb(); // 한 건마다 저장하지 않고 10건씩 묶어서 저장
        }
      } catch (err) {
        failed++;
        console.warn(`[NVD] ${cve} 조회 실패: ${err.message}`);
        if (/요청 제한/.test(err.message)) break;
      }
      if (i < targets.length - 1) await sleep(wait);
    }
  } finally {
    enriching = false;
    if (fetched) saveDb();
  }
  const updated = recomputeSeverities();
  if (fetched || failed) console.log(`[NVD] CVSS 조회 ${fetched}건 / 실패 ${failed}건`);
  return { fetched, failed, updated };
}
