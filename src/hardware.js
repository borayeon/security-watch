// 하드웨어 모델명으로 등록한 기술: KISA 공지에는 모델명이 아니라 그 장비의 드라이버·운영체제 이름과 버전으로 나옴
// (NVIDIA T1000 → 'RTX/Quadro/NVS (Windows) 616.92', FortiGate 100F → 'FortiOS', PA-220 → 'PAN-OS')
// 그대로 두면 관련 공지를 하나도 찾지 못하므로, 공지에 적히는 이름으로 바꿔서 찾음

// NVIDIA 그래픽카드 계열: 공지의 제품 칸이 GeForce / RTX·Quadro·NVS / Tesla로 나뉘고 해결 버전이 다름
const NOT_DRIVER = /vgpu|virtual gpu|container|toolkit|cuda|jetson|shield|dgx|bluefield|connectx|mellanox|geforce now|experience|nvidia app|nemo|triton|broadcast|omniverse|remix|riva|megatron|cumulus/;
const GEFORCE = /geforce|(?:^|\s)(?:gtx|gt|mx)\s?\d{3,4}|(?:^|\s)rtx\s?[2-9]0[5-9]0(?!\d)|(?:^|\s)titan(?:\s|$)/;
const PRO = /quadro|(?:^|\s)nvs(?:\s|$)|(?:^|\s)rtx\s?(?:pro(?:\s|$)|a\d{3,4}|\d{3,4}(?!\d))/;
const PRO_SHORT = /(?:^|\s)t(?:400|500|550|600|1000|1200|2000)(?!\d)/;     // T1000처럼 짧은 이름은 회사 이름이 함께 있을 때만
const TESLA = /tesla\s?[a-z]\d+|(?:^|\s)(?:a|h|b|l|v|p|k|t)(?:2|4|10|16|30|40[s]?|80|100|200)(?!\d)/;
const DRIVER = /그래픽|디스플레이\s?드라이버|드라이버|graphics|gpu|(?:display\s)?driver/;

function gpuClass(low, aliases) {
  if (NOT_DRIVER.test(low)) return "";
  const brand = /nvidia|엔비디아/.test(low) || aliases.some(a => /^(?:nvidia|엔비디아)$/i.test(String(a).trim()));
  if (/geforce|quadro/.test(low) || brand) {
    const n = low.replace(/nvidia|엔비디아/g, " ").replace(/\s+/g, " ").trim();
    if (PRO.test(n) && !/geforce/.test(n) && !GEFORCE.test(n) || /quadro/.test(n) || PRO_SHORT.test(n)) return "pro";
    if (GEFORCE.test(n)) return "geforce";
    if (TESLA.test(n)) return "tesla";
    if (DRIVER.test(n)) return "any";
    return "";
  }
  if (/^rtx\s?a\d{3,4}(?:\s|$)/.test(low)) return "pro";
  if (/^(?:gtx\s?\d{3,4}|rtx\s?[2-9]0[5-9]0)(?!\d)/.test(low)) return "geforce";
  return "";
}

// 모델명 → 그 장비에서 도는 운영체제 이름 (검색: 지난 공지를 찾을 때 쓰는 제목 속 회사 이름)
const DEVICES = [
  { re: /^(?:fortinet\s+)?(?:fortigate|fgt?)[\s-]*(?:vm)?\d+[a-z]*\b/, os: "FortiOS", search: "Fortinet" },
  { re: /^(?:palo alto(?: networks)?\s+)?pa-\d{3,4}[a-z]*\b/, os: "PAN-OS", search: "Palo Alto" },
  { re: /^(?:synology\s+(?:nas\s+)?|시놀로지\s+(?:nas\s+)?)(?:ds|rs|fs|hd|sa|dva)\d{2,5}[a-z+]*|^(?:ds|rs)\d{3,4}(?:\+|xs|play|j\b|slim)/, os: "DSM", search: "Synology" },
  { re: /^sonicwall\s+(?:tz|nsa|nssp|nsv)[\s-]?\d+|^nsa\s?\d{4}$/, os: "SonicOS", search: "SonicWall" },
  { re: /^(?:cisco\s+)?catalyst\s?(?:9\d{3}|3650|3850)[a-z]*\b|^cisco\s+(?:isr\s?4\d{3}|asr\s?1\d{3}|c?9[2-6]00[a-z]*)\b/, os: "Cisco IOS XE", search: "Cisco" },
  { re: /^(?:cisco\s+)?catalyst\s?(?:2960|3560|3750|4500|6500)[a-z]*\b|^cisco\s+isr\s?[123]9\d{2}\b/, os: "Cisco IOS", search: "Cisco" }
];

const cache = new Map();
// 반환: null | { label: 공지에 적히는 이름, search, gpu?: "pro"|"geforce"|"tesla"|"any", os?: 운영체제 이름 }
export function hardwareOf(tech) {
  const low = String(tech?.name || "").normalize("NFC").trim().toLowerCase().replace(/\s+/g, " ");
  if (!low) return null;
  const key = low + "\n" + (tech.aliases || []).join(",").toLowerCase();
  if (cache.has(key)) return cache.get(key);
  let r = null;
  const gpu = gpuClass(low, tech.aliases || []);
  if (gpu) r = { label: "NVIDIA 그래픽 드라이버", search: "NVIDIA", gpu };
  else { const d = DEVICES.find(x => x.re.test(low)); if (d) r = { label: d.os, search: d.search, os: d.os }; }
  if (cache.size > 2000) cache.clear();
  cache.set(key, r);
  return r;
}
// 화면 안내: 어떤 이름으로 찾고, 현재 버전에 무엇을 적어야 하는지
export function hardwareNote(tech) {
  const h = hardwareOf(tech);
  if (!h) return "";
  return h.gpu ? (gpuClassOnly(tech) ? "" : "KISA 공지에는 모델명 대신 'NVIDIA 그래픽 드라이버' 이름으로 나옵니다. 현재 버전에는 드라이버 버전을 적으세요.")
    : `KISA 공지에는 모델명 대신 '${h.label}' 이름으로 나옵니다. 현재 버전에는 ${h.label} 버전을 적으세요.`;
}
const gpuClassOnly = (tech) => hardwareOf(tech)?.gpu === "any";

// 장치 관리자에는 드라이버 버전이 32.0.15.9636처럼 나옴 → NVIDIA 표기 596.36
export function gpuVersion(text) {
  const m = String(text || "").trim().match(/^\d{2}\.\d+\.1(\d)\.(\d)(\d{3})$|^\d{2}\.\d+\.1(\d)\.(\d{4})$/);
  if (!m) return String(text || "").trim();
  const tail = m[4] ? m[4] + m[5] : m[1] + m[2] + m[3];
  return `${tail.slice(0, 3)}.${tail.slice(3)}`;
}
const CLASS_RE = { pro: /rtx|quadro|(?<!v)nvs/, geforce: /geforce/, tesla: /tesla/, any: /geforce|rtx|quadro|nvs|tesla/ };
// 드라이버 버전이 두 자리(616.92)면 Windows, 세 자리(615.71.09)면 Linux용
const gpuOs = (cur) => { const n = gpuVersion(cur).match(/^v?\d{3}(?:\.\d+)+/)?.[0].split(".").length; return n === 2 ? "windows" : n >= 3 ? "linux" : ""; };
function gpuCell(cell, gpu, os) {
  const c = String(cell || "").toLowerCase();
  if (/vgpu|virtual gpu|cloud gaming/.test(c) || !CLASS_RE[gpu].test(c)) return false;
  const has = c.match(/windows|linux/g) || [];
  return !os || !has.length || has.includes(os);
}
// 공지 글이 이 그래픽카드의 드라이버 공지인지
export function gpuPost(title, body, tech) {
  if (!/nvidia|엔비디아/.test(title)) return false;
  const { gpu } = hardwareOf(tech), os = gpuOs(tech.currentVersion);
  const cells = body.split(/[\n|]/).map(x => x.trim()).filter(x => x.length < 160 && CLASS_RE.any.test(x) && /windows|linux/.test(x));
  if (cells.length) return cells.some(c => gpuCell(c, gpu, os));
  return /(?:gpu )?display(?: driver)?|gpu driver|그래픽 드라이버/.test(body) || CLASS_RE[gpu].test(body);
}
// 버전 표에서 이 그래픽카드가 쓰는 드라이버 행. NVIDIA는 드라이버 계열(R580, R595 …)마다 해결 버전을 따로 적으므로
// 지금 버전과 같은 계열, 없으면 바로 위 계열의 행만 봄 (596.90을 쓰는데 610.88로 올리라고 하지 않음)
export function gpuRows(tech, rows) {
  const { gpu } = hardwareOf(tech), cur = gpuVersion(tech.currentVersion), os = gpuOs(cur);
  const branch = (v) => Number((String(v.fixed || "").match(/(?<![\d.])(\d{3})\.\d+/) || [])[1]) || 0;
  const mine = rows.filter(v => gpuCell(v.product, gpu, os) && branch(v));
  const now = Number((cur.match(/^v?(\d{3})\./) || [])[1]) || 0;
  let use = mine;
  if (now && mine.length) {
    const all = [...new Set(mine.map(branch))].sort((a, b) => a - b);
    const pick = all.find(b => b >= now) ?? all.at(-1);
    use = mine.filter(v => branch(v) === pick);
  }
  return use.map(v => ({ ...v, affected: String(v.affected || "").replace(/^\s*R\d{3}\s+(?=\d)/i, "") }));
}
