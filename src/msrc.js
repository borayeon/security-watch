// MS 정기 보안 업데이트 공지 보강: KISA 공지에는 제품군·CVE 목록만 있고 빌드 번호가 없어서
// SQL Server처럼 '업데이트할 버전'을 계산할 수 없음 → MSRC 보안 업데이트 API(CVRF)의 FixedBuild로 보강
// 예: Microsoft SQL Server 2022 for x64-based Systems (GDR) → 16.0.1165.1 (KB5136064)

const UA = "Security-Watch/1.0 (+internal security monitoring)";
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

// 보강할 제품: 빌드 번호를 그대로 버전으로 입력하는 제품만
// (Azure Linux 패키지의 nginx·nodejs·kernel 등은 사내 nginx·Node.js와 혼동되므로 넣지 않음,
//  Windows는 FixedBuild가 10.0.20348.xxxx 형식이라 앱의 빌드 번호 입력 형식과 달라 넣지 않음)
const PRODUCTS = /^Microsoft SQL Server \d{4}\b/i;

// KISA 'MS N월 보안 위협에 따른 정기 보안 업데이트 권고' 공지인지
export function isMsMonthlyBulletin(title) {
  return /(^|[^a-z])(ms|microsoft)([^a-z]|$)|마이크로소프트/i.test(String(title || "")) &&
    /\d{1,2}\s*월[^\n]*정기\s*보안\s*업데이트/.test(String(title || ""));
}

// MSRC 문서 ID (예: 2026-Dec): 본문의 releaseNote 링크 → 제목의 'N월' + 게시 연도
export function msrcMonthId({ title, content, published_at }) {
  const link = String(content || "").match(/releaseNote\/(\d{4})-([A-Za-z]{3})\b/);
  if (link) {
    const m = MONTHS.find(x => x.toLowerCase() === link[2].toLowerCase());
    if (m) return `${link[1]}-${m}`;
  }
  const mon = Number((String(title || "").match(/(\d{1,2})\s*월/) || [])[1]);
  const pub = String(published_at || "").match(/^(\d{4})-(\d{2})/);
  if (!mon || mon > 12 || !pub) return "";
  // 1월 공지가 전년 12월 업데이트를 다루는 경우는 없지만, 게시월보다 큰 달이면 전년으로 봄
  const year = Number(pub[1]) - (mon > Number(pub[2]) ? 1 : 0);
  return `${year}-${MONTHS[mon - 1]}`;
}

// CVRF 문서 → 버전 표 행 [{ cve, product, affected, fixed, source }]
export function msrcRows(doc) {
  const names = {};
  const walk = (b) => {
    for (const p of b?.Product || []) names[p.ProductID] = p.Value;
    for (const c of b?.Branch || []) walk(c);
  };
  for (const b of doc?.ProductTree?.Branch || []) walk(b);
  for (const p of doc?.ProductTree?.FullProductName || []) names[p.ProductID] = p.Value;

  const byKey = new Map();
  for (const v of doc?.Vulnerability || []) {
    for (const r of v.Remediations || []) {
      // Type 2 = Vendor Fix
      if (r.Type !== 2 || !r.FixedBuild) continue;
      const kb = String(r.Description?.Value || "").match(/^\d{6,8}$/)?.[0];
      for (const id of r.ProductID || []) {
        const product = String(names[id] || "").replace(/\s+on Windows$/i, "").trim();
        if (!PRODUCTS.test(product)) continue;
        const fixed = `${r.FixedBuild}${kb ? ` (KB${kb})` : ""}`;
        const key = `${product}|${fixed}`.toLowerCase();
        const row = byKey.get(key) || { cve: "", product, affected: "", fixed, source: "msrc", cves: new Set() };
        row.cves.add(v.CVE);
        byKey.set(key, row);
      }
    }
  }
  return [...byKey.values()]
    .map(({ cves, ...r }) => ({ ...r, cve: [...cves].sort().join(", ") }))
    .sort((a, b) => a.product.localeCompare(b.product));
}

export async function fetchMsrcRows(monthId) {
  if (!/^\d{4}-[A-Z][a-z]{2}$/.test(String(monthId || ""))) return null;
  const res = await fetch(`https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/${monthId}`, {
    headers: { "User-Agent": UA, Accept: "application/json" },
    signal: AbortSignal.timeout(90000)
  });
  // 아직 발표 전이거나 없는 달
  if (res.status === 404) return [];
  if (!res.ok) throw new Error(`MSRC HTTP ${res.status}`);
  return msrcRows(await res.json());
}
