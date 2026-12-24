// 작은 Word(.docx) 파일 만들기: 외부 라이브러리 없이 ZIP + WordprocessingML (보고서 내용은 report.js)
import { zip, xmlEsc } from "./xlsx.js";

const TONE = { critical: "B42318", high: "C2410C", medium: "92600A", low: "0369A1", good: "15803D", muted: "6B7280" };
const W = 10092; // 본문 너비 (A4, 좌우 여백 16mm, 1/20pt)
const run = (t, { b, color, sz, u } = {}) => `<w:r><w:rPr>${b ? "<w:b/>" : ""}${color ? `<w:color w:val="${color}"/>` : ""}${sz ? `<w:sz w:val="${sz}"/><w:szCs w:val="${sz}"/>` : ""}${u ? '<w:u w:val="single"/>' : ""}</w:rPr>${String(t).split(/\r?\n/).map(x => `<w:t xml:space="preserve">${xmlEsc(x)}</w:t>`).join("<w:br/>")}</w:r>`;
const para = (inner, { style = "", after, before, align, keep } = {}) => `<w:p><w:pPr>${style ? `<w:pStyle w:val="${style}"/>` : ""}${keep ? "<w:keepNext/>" : ""}${after != null || before != null ? `<w:spacing${before != null ? ` w:before="${before}"` : ""}${after != null ? ` w:after="${after}"` : ""}/>` : ""}${align ? `<w:jc w:val="${align}"/>` : ""}</w:pPr>${inner}</w:p>`;
const field = (name) => `<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> ${name} </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>1</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>`;

export function buildDocx(report) {
  const links = [];
  const linkId = (url) => { let i = links.indexOf(url); if (i < 0) i = links.push(url) - 1; return `rIdL${i + 1}`; };
  const cellXml = (cell) => {
    const c = cell !== null && typeof cell === "object" ? cell : { v: cell };
    const isLink = /^https?:\/\//i.test(c.link || "");
    const main = run(c.v ?? "", { b: c.bold || (c.tone && c.tone !== "muted"), color: isLink ? "1D4ED8" : TONE[c.tone], sz: 18 });
    return para(isLink ? `<w:hyperlink r:id="${linkId(c.link)}">${main}</w:hyperlink>` : main, { after: 0 })
      + (c.sub ? para(run(c.sub, { color: "6B7280", sz: 15 }), { after: 0 }) : "");
  };
  const line = (side, color, sz = 4) => `<w:${side} w:val="single" w:sz="${sz}" w:space="0" w:color="${color}"/>`;
  const table = (columns, rows) => {
    const sum = columns.reduce((n, c) => n + c.w, 0), widths = columns.map(c => Math.round(W * c.w / sum));
    const tc = (i, inner, head) => `<w:tc><w:tcPr><w:tcW w:w="${widths[i]}" w:type="dxa"/>${head ? '<w:shd w:val="clear" w:color="auto" w:fill="F1F4F9"/>' : ""}</w:tcPr>${inner}</w:tc>`;
    return `<w:tbl><w:tblPr><w:tblW w:w="${W}" w:type="dxa"/><w:tblBorders>${line("top", "1F3A5F", 8)}${line("bottom", "CBD5E1")}${line("insideH", "E2E8F0")}</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:left w:w="80" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr>
<w:tblGrid>${widths.map(w => `<w:gridCol w:w="${w}"/>`).join("")}</w:tblGrid>
<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>${columns.map((c, i) => tc(i, para(run(c.label, { b: true, color: "334155", sz: 17 }), { after: 0 }), true)).join("")}</w:tr>
${rows.map(r => `<w:tr><w:trPr><w:cantSplit/></w:trPr>${r.map((c, i) => tc(i, cellXml(c))).join("")}</w:tr>`).join("\n")}</w:tbl>`;
  };

  const body = [];
  body.push(para(run(report.title), { style: "Title" }));
  body.push(para(report.meta.map(([k, v], i) => (i ? run("   |   ", { color: "CBD5E1", sz: 18 }) : "") + run(`${k} `, { color: "6B7280", sz: 18 }) + run(v, { sz: 18 })).join(""), { after: 200 }));
  const kw = Math.floor(W / report.kpis.length);
  body.push(`<w:tbl><w:tblPr><w:tblW w:w="${W}" w:type="dxa"/><w:tblBorders>${line("top", "CBD5E1")}${line("bottom", "CBD5E1")}${line("insideV", "E2E8F0")}</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="100" w:type="dxa"/><w:left w:w="140" w:type="dxa"/><w:bottom w:w="100" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>${report.kpis.map(() => `<w:gridCol w:w="${kw}"/>`).join("")}</w:tblGrid><w:tr>${report.kpis.map(k =>
    `<w:tc><w:tcPr><w:tcW w:w="${kw}" w:type="dxa"/></w:tcPr>${para(run(k.label, { color: "6B7280", sz: 17 }), { after: 0 })}${para(run(k.value, { b: true, sz: 36, color: TONE[k.tone] || "111827" }) + run(` ${k.unit}`, { sz: 18, color: "6B7280" }), { after: 0 })}</w:tc>`).join("")}</w:tr></w:tbl>`);
  body.push(para(run(report.summary), { before: 200, after: 120 }));
  for (const s of report.sections) {
    body.push(para(run(s.title), { style: "Heading1", keep: true }));
    body.push(s.rows.length ? table(s.columns, s.rows) : para(run(s.empty, { color: "6B7280" })));
    if (s.note) body.push(para(run(s.note, { color: "6B7280", sz: 17 }), { before: 80 }));
  }
  if (report.opinion) {
    body.push(para(run(report.opinionTitle), { style: "Heading1", keep: true }));
    for (const l of report.opinion.split(/\r?\n/)) body.push(para(run(l), { after: 60 }));
  }

  const NS = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"';
  const HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n';
  const REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
  const FONT = '<w:rFonts w:ascii="맑은 고딕" w:eastAsia="맑은 고딕" w:hAnsi="맑은 고딕" w:cs="맑은 고딕"/>';
  return zip([
    { name: "[Content_Types].xml", data: `${HEAD}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/><Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>` },
    { name: "_rels/.rels", data: `${HEAD}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="${REL}/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>` },
    { name: "docProps/core.xml", data: `${HEAD}<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>${xmlEsc(report.title)}</dc:title><dcterms:created xsi:type="dcterms:W3CDTF">${new Date().toISOString().replace(/\.\d+Z$/, "Z")}</dcterms:created></cp:coreProperties>` },
    { name: "word/document.xml", data: `${HEAD}<w:document ${NS}><w:body>${body.join("\n")}<w:sectPr><w:footerReference w:type="default" r:id="rId2"/><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1020" w:right="907" w:bottom="1020" w:left="907" w:header="500" w:footer="500" w:gutter="0"/></w:sectPr></w:body></w:document>` },
    { name: "word/footer1.xml", data: `${HEAD}<w:ftr ${NS}>${para(field("PAGE") + run(" / ") + field("NUMPAGES"), { align: "center", after: 0 })}</w:ftr>` },
    { name: "word/styles.xml", data: `${HEAD}<w:styles ${NS}><w:docDefaults><w:rPrDefault><w:rPr>${FONT}<w:color w:val="1F2937"/><w:sz w:val="20"/><w:szCs w:val="20"/><w:lang w:val="ko-KR" w:eastAsia="ko-KR"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>
<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:after="80"/></w:pPr><w:rPr><w:b/><w:color w:val="111827"/><w:sz w:val="38"/><w:szCs w:val="38"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before="300" w:after="100"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:color w:val="1F3A5F"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr></w:style></w:styles>` },
    { name: "word/_rels/document.xml.rels", data: `${HEAD}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="${REL}/styles" Target="styles.xml"/><Relationship Id="rId2" Type="${REL}/footer" Target="footer1.xml"/>${links.map((u, i) => `<Relationship Id="rIdL${i + 1}" Type="${REL}/hyperlink" Target="${xmlEsc(u)}" TargetMode="External"/>`).join("")}</Relationships>` }
  ]);
}
