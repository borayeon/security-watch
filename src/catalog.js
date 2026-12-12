import fs from "node:fs";
import path from "node:path";
import { listPosts } from "./db.js";
import { decodeEntities } from "./kisaParser.js";
import { appHome, writeFileAtomic } from "./paths.js";

const catalogFile = process.env.CATALOG_FILE
  ? path.resolve(process.env.CATALOG_FILE)
  : path.join(appHome, "data", "kisa-catalog.json");

const ALIAS_HINTS = {
  "node.js": ["nodejs", "node"],
  "postgresql": ["postgres"],
  "windows server": ["windows", "microsoft", "윈도우"],
  "microsoft": ["ms", "windows", "마이크로소프트"],
  "microsoft iis": ["iis", "microsoft"],
  "microsoft azure": ["azure", "애저"],
  "microsoft office": ["office", "오피스"],
  "microsoft edge": ["edge"],
  "linux kernel": ["linux", "리눅스"],
  "linux": ["리눅스"],
  "python": ["파이썬"],
  "docker": ["도커"],
  "nvidia": ["엔비디아"],
  "mongodb server": ["mongodb", "mongo"],
  "mongodb": ["mongo"],
  "google chrome": ["chrome", "크롬"],
  "vmware": ["esxi", "vcenter"],
  "apache": ["httpd", "tomcat"],
  "adobe": ["acrobat", "coldfusion"],
  "citrix": ["netscaler"],
  "fortinet": ["fortigate", "fortianalyzer", "fortimanager"],
  "palo alto networks": ["pan-os", "palo alto"],
  "atlassian": ["jira", "confluence"]
};

const SKIP_PRODUCTS = new Set([
  "full client", "host", "quick support", "portable", "windows arm client",
  "quick support (android)", "seeburger bis"
]);

function suggestAliases(name) {
  const low = name.toLowerCase();
  const out = new Set(ALIAS_HINTS[low] || []);
  const first = low.split(/\s+/)[0];
  if (first && first.length >= 3 && first !== low) out.add(first);
  const nodot = low.replace(/\./g, "");
  if (nodot.length >= 3 && nodot !== low) out.add(nodot);
  return [...out];
}

// KISA 공지 제목에서 벤더/기술명 추출 (예: "Node.js 제품 보안 업데이트 권고" -> "Node.js")
export function extractTitleVendor(title = "") {
  const t = String(title).trim();
  const m1 = t.match(/^(.+?)\s+(?:플러그인|제품)\s*보안\s*업데이트\s*권고/);
  if (m1) return m1[1].trim();
  if (/^MS\s+\d+월\b/i.test(t)) return "Microsoft";
  const m2 = t.match(/^(.+?)\s+보안\s*업데이트\s*권고/);
  if (m2) {
    const cand = m2[1].trim();
    if (cand.length <= 32 && !/따른|대비|긴급|정기|위협|유포|주의/.test(cand)) return cand;
  }
  return "";
}

// 상세 표의 제품명 정규화 (예: "PAN-OS 10.2" -> "PAN-OS", "Microsoft IIS (Windows...)" -> "Microsoft IIS")
function normalizeProduct(raw = "") {
  let s = String(raw).replace(/\s+/g, " ").trim();
  if (!s) return "";
  s = s.replace(/\s*\([^)]*\)\s*/g, " ").trim();
  s = s.replace(/\s+\d+(?:\.\d+)*$/, "").trim();
  if (s.length < 2 || s.length > 48) return "";
  if (SKIP_PRODUCTS.has(s.toLowerCase())) return "";
  return s;
}

function loadArchive() {
  if (!fs.existsSync(catalogFile)) return { syncedAt: "", items: [] };
  try { return JSON.parse(fs.readFileSync(catalogFile, "utf8")); }
  catch { return { syncedAt: "", items: [] }; }
}

export function hasArchive() {
  return fs.existsSync(catalogFile);
}

export async function syncKisaCatalog(pages = 15) {
  const seen = new Map();
  for (let p = 1; p <= pages; p++) {
    const url = `https://www.boho.or.kr/kr/bbs/list.do?bbsId=B0000133&menuNo=205020&pageIndex=${p}`;
    try {
      const res = await fetch(url, {
        headers: { "User-Agent": "Security-Watch/1.0 (+internal security monitoring)" },
        signal: AbortSignal.timeout(8000)
      });
      if (!res.ok) break;
      const html = await res.text();
      let added = 0;
      for (const m of html.matchAll(/nttId=(\d+)[^>]*>([^<]+)</gi)) {
        const nttId = m[1];
        const title = decodeEntities(m[2]).replace(/\s+/g, " ").trim();
        if (!title || seen.has(nttId)) continue;
        seen.set(nttId, {
          nttId,
          title,
          link: `https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&menuNo=205020&nttId=${nttId}`
        });
        added++;
      }
      if (added === 0) break;
    } catch (err) {
      console.warn(`[CATALOG] ${p}페이지 조회 실패: ${err.message}`);
      break;
    }
  }
  const payload = { syncedAt: new Date().toISOString(), items: [...seen.values()] };
  writeFileAtomic(catalogFile, JSON.stringify(payload, null, 2), "utf8");
  return payload;
}

const COMMON_STACKS = [
  ["Nginx", ["nginx"]], ["FastAPI", ["fastapi"]], ["Redis", ["redis"]],
  ["MySQL", ["mysql"]], ["MariaDB", ["mariadb"]], ["Ubuntu", ["ubuntu"]],
  ["Debian", ["debian"]], ["Kubernetes", ["k8s", "kubernetes"]],
  ["Tomcat", ["tomcat", "apache tomcat"]], ["Elasticsearch", ["elasticsearch"]],
  ["Grafana", ["grafana"]], ["Docker", ["도커"]], ["Python", ["파이썬"]],
  ["Java", ["jdk", "openjdk"]], ["React", ["react"]], ["Next.js", ["nextjs"]]
];

function collectCatalogMap({ includeCommon = false } = {}) {
  const map = new Map();
  const upsert = (name, info) => {
    const clean = String(name || "").trim();
    if (!clean) return;
    const key = clean.toLowerCase();
    const cur = map.get(key) || {
      name: clean,
      aliases: suggestAliases(clean),
      latestFixed: "",
      advisoryLink: "",
      postTitle: "",
      publishedAt: "",
      count: 0,
      hasDetail: false
    };
    cur.count += info.count ?? 1;
    if (info.hasDetail) cur.hasDetail = true;
    if (info.latestFixed && !cur.latestFixed) cur.latestFixed = info.latestFixed;
    if (info.advisoryLink && !cur.advisoryLink) cur.advisoryLink = info.advisoryLink;
    if (info.postTitle && !cur.postTitle) cur.postTitle = info.postTitle;
    if (info.publishedAt && !cur.publishedAt) cur.publishedAt = info.publishedAt;
    if (info.aliases?.length) cur.aliases = [...new Set([...cur.aliases, ...info.aliases])];
    map.set(key, cur);
  };

  if (includeCommon) {
    for (const [name, aliases] of COMMON_STACKS) {
      upsert(name, { aliases, count: 0 });
    }
  }

  // 1) 로컬 SQLite에 저장된 KISA 상세 공지 (정밀 제품명 + 해결 버전 포함)
  for (const p of listPosts({ limit: 0 })) {
    const vendor = extractTitleVendor(p.title);
    if (vendor) {
      upsert(vendor, {
        advisoryLink: p.link,
        postTitle: p.title,
        publishedAt: p.published_at || "",
        hasDetail: Boolean(p.content || p.extracted_versions?.length)
      });
    }
    for (const v of p.extracted_versions || []) {
      const prod = normalizeProduct(v.product);
      if (!prod) continue;
      upsert(prod, {
        aliases: vendor && vendor.toLowerCase() !== prod.toLowerCase() ? [vendor.toLowerCase()] : [],
        latestFixed: v.fixed || "",
        advisoryLink: p.link,
        postTitle: p.title,
        publishedAt: p.published_at || "",
        hasDetail: true
      });
    }
    // MS 정기 보안업데이트 본문에서 주요 제품명 추출
    if (/windows server/i.test(p.content || "")) {
      upsert("Windows Server", {
        advisoryLink: p.link, postTitle: p.title, publishedAt: p.published_at || "", hasDetail: true
      });
    }
    if (/microsoft azure/i.test(p.content || "")) {
      upsert("Microsoft Azure", {
        advisoryLink: p.link, postTitle: p.title, publishedAt: p.published_at || "", hasDetail: true
      });
    }
  }

  // 2) KISA 게시판 과거 이력 캐시
  const archive = loadArchive();
  for (const item of archive.items || []) {
    const vendor = extractTitleVendor(item.title);
    if (!vendor) continue;
    upsert(vendor, { advisoryLink: item.link, postTitle: item.title });
  }

  return { map, syncedAt: archive.syncedAt || "" };
}

export function getTechCatalog(query = "") {
  const { map, syncedAt } = collectCatalogMap();

  const q = String(query || "").trim().toLowerCase();
  let list = [...map.values()];
  if (q) {
    list = list.filter(x =>
      x.name.toLowerCase().includes(q) ||
      x.aliases.some(a => a.includes(q)) ||
      x.postTitle.toLowerCase().includes(q)
    );
  }
  list.sort((a, b) => {
    if (q) {
      const ap = a.name.toLowerCase().startsWith(q) ? 1 : 0;
      const bp = b.name.toLowerCase().startsWith(q) ? 1 : 0;
      if (ap !== bp) return bp - ap;
    }
    if (a.hasDetail !== b.hasDetail) return Number(b.hasDetail) - Number(a.hasDetail);
    if (a.count !== b.count) return b.count - a.count;
    return a.name.localeCompare(b.name);
  });

  return { syncedAt, total: map.size, items: list.slice(0, 30) };
}

function buildCatalogMap() {
  return collectCatalogMap({ includeCommon: true }).map;
}

const VER_RE = /\bv?(\d+\.\d+(?:\.\d+)*(?:-[\w.]+)?)\b/i;
const YEAR_VER_RE = /\b(20(?:1[2-9]|2[0-9]))\b/;

function extractVersion(text = "") {
  const m = text.match(VER_RE);
  if (m) return { version: m[1], index: m.index, raw: m[0] };
  const y = text.match(YEAR_VER_RE);
  if (y) return { version: y[1], index: y.index, raw: y[0] };
  return null;
}

function findCatalogMatch(name, map) {
  const low = name.toLowerCase().trim();
  if (map.has(low)) return map.get(low);
  for (const entry of map.values()) {
    if (entry.aliases.some(a => a === low)) return entry;
  }
  return null;
}

function scanKnownInProse(line, map) {
  const found = [];
  const used = [];
  const overlaps = (s, e) => used.some(([a, b]) => s < b && e > a);
  const entries = [...map.values()].sort((a, b) => b.name.length - a.name.length);
  for (const e of entries) {
    const terms = [e.name, ...e.aliases.filter(a => a !== "windows" && a !== "linux")];
    for (const term of terms) {
      if (term.length < 3) continue;
      const escTerm = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const re = /^[\x00-\x7f]+$/.test(term)
        ? new RegExp(`(?:^|[^a-z0-9])(${escTerm})(?:$|[^a-z0-9])`, "i")
        : new RegExp(`(${escTerm})`, "i");
      const m = re.exec(line);
      if (m) {
        const start = m.index + m[0].indexOf(m[1]);
        const end = start + m[1].length;
        if (overlaps(start, end)) continue;
        used.push([start, end]);
        const after = line.slice(end, end + 28);
        const ver = extractVersion(after);
        found.push({ name: e.name, version: ver?.version || "", cat: e, pos: start });
        break;
      }
    }
  }
  found.sort((a, b) => a.pos - b.pos);
  return found;
}

// 자유 텍스트 / GPT 응답 / 표 / JSON을 분석해 시스템명과 기술 목록 추출
export function parseSystemText(rawText = "") {
  const text = String(rawText || "").trim();
  if (!text) return { systemName: "", items: [] };
  const map = buildCatalogMap();

  const makeItem = (rawName, version = "", extraAliases = []) => {
    const clean = String(rawName || "").replace(/\s+/g, " ").trim();
    if (!clean || clean.length > 60) return null;
    const cat = findCatalogMatch(clean, map);
    const name = cat ? cat.name : clean;
    const aliases = [...new Set([...(cat?.aliases || suggestAliases(name)), ...extraAliases.map(x => x.trim().toLowerCase()).filter(Boolean)])];
    return {
      name,
      currentVersion: String(version || "").trim(),
      aliases,
      advisoryLink: cat?.advisoryLink || "",
      latestFixed: cat?.latestFixed || "",
      kisaCount: cat?.count || 0
    };
  };

  let systemName = "";
  const out = new Map();
  const add = (item) => {
    if (!item) return;
    const k = item.name.toLowerCase();
    const prev = out.get(k);
    if (!prev) { out.set(k, item); return; }
    if (!prev.currentVersion && item.currentVersion) prev.currentVersion = item.currentVersion;
    prev.aliases = [...new Set([...prev.aliases, ...item.aliases])];
  };

  // 1) JSON 입력 지원
  const jsonText = text.replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "").trim();
  if (jsonText.startsWith("[") || jsonText.startsWith("{")) {
    try {
      const parsed = JSON.parse(jsonText);
      const arr = Array.isArray(parsed) ? parsed : (parsed.techs || parsed.technologies || parsed.items || []);
      if (!Array.isArray(parsed)) systemName = String(parsed.systemName || parsed.system || parsed.name || "").trim();
      for (const it of arr) {
        if (typeof it === "string") add(makeItem(it));
        else if (it?.name) {
          const al = Array.isArray(it.aliases) ? it.aliases : String(it.aliases || "").split(",");
          add(makeItem(it.name, it.currentVersion || it.version || "", al));
        }
      }
      if (out.size) return { systemName, items: [...out.values()] };
    } catch { /* fallback to text parsing */ }
  }

  // 2) 줄 단위 + 자연어 문장 파싱
  const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  for (let idx = 0; idx < lines.length; idx++) {
    let line = lines[idx].replace(/[*`]/g, "").trim();
    if (!line || /^\|?[\s:-]+\|[\s|:-]*$/.test(line)) continue;

    // 시스템명 헤더 감지
    const sysM = line.match(/^(?:시스템명?|서버명?|서비스명?|환경|대상)\s*[:：]\s*(.+)$/i)
      || (idx === 0 ? line.match(/^#{1,3}\s+(.+)$/) : null);
    if (sysM && !systemName) { systemName = sysM[1].trim(); continue; }

    // 마크다운 표 / 파이프 구분 (기술 | 버전 | 키워드)
    if (line.includes("|")) {
      const cells = line.replace(/^\|/, "").replace(/\|$/, "").split("|").map(c => c.trim());
      if (cells.length >= 2) {
        if (/^(기술|제품|소프트웨어|항목|구분|name|tech)$/i.test(cells[0])) continue;
        const ver = extractVersion(cells[1])?.version || (cells[1] && /^[\d.v-]+$/i.test(cells[1]) ? cells[1].replace(/^v/i, "") : "");
        const al = cells[2] && !/[가-힣]/.test(cells[2]) && cells[2].length <= 40 ? cells[2].split(",") : [];
        add(makeItem(cells[0], ver, al));
        continue;
      }
    }

    // 목록 기호 제거 (-, *, 1., 1))
    line = line.replace(/^(?:[-*•▶▪]|\d+[.)])\s*/, "").trim();
    if (!line) continue;
    if (/^(?:기술|목록|주요|참고|요약|설명)\s*[:：]?$/i.test(line)) continue;

    // 문장 안에 여러 기술이 함께 들어있는 경우 스캔 (또는 쉼표 구분)
    const proseHits = scanKnownInProse(line, map);
    if (proseHits.length >= 2 || (line.length > 42 && proseHits.length >= 1)) {
      proseHits.forEach(h => add(makeItem(h.name, h.version)));
      continue;
    }

    // 쉼표로 나열된 짧은 기술 목록 (예: "Nginx, Docker, Redis")
    if (line.includes(",") && !/\([^)]*,[^)]*\)/.test(line) && line.split(",").every(p => p.trim().length <= 28)) {
      for (const part of line.split(",")) {
        const ver = extractVersion(part);
        const name = (ver ? part.replace(ver.raw, "") : part).trim();
        if (name) add(makeItem(name, ver?.version || ""));
      }
      continue;
    }

    // 단일 항목 줄 (예: "PostgreSQL 16.4 (운영 DB)" 또는 "Node.js: v22.13.0")
    const prefixCat = line.match(/^([^:：]+)\s*[:：]\s*(.+)$/);
    if (prefixCat && /^(웹서버|백엔드|프론트엔드|데이터베이스|DB|OS|운영체제|컨테이너|런타임|프레임워크)$/i.test(prefixCat[1].trim())) {
      const subHits = scanKnownInProse(prefixCat[2], map);
      if (subHits.length) { subHits.forEach(h => add(makeItem(h.name, h.version))); continue; }
      line = prefixCat[2].trim();
    }

    const ver = extractVersion(line);
    let namePart = ver ? line.slice(0, ver.index) : line;
    namePart = namePart
      .replace(/\([^)]*\)/g, " ")
      .replace(/\s+[-–—/]\s+.*$/, "")
      .replace(/(?:^|\s)(?:버전|ver\.?|version)\s*[:：]?\s*$/i, "")
      .replace(/[:：]\s*$/, "")
      .trim();
    if (!namePart && ver) namePart = line.replace(ver.raw, "").replace(/[():：-]/g, " ").trim();
    if (namePart && !/[가-힣]{8,}/.test(namePart)) {
      add(makeItem(namePart, ver?.version || ""));
    }
  }

  return { systemName, items: [...out.values()] };
}
