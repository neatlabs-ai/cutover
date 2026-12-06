"""Editable Word report."""
from __future__ import annotations

import io

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor

from . import clean

SEV = {"critical": RGBColor(0xC6, 0x28, 0x28), "high": RGBColor(0xD9, 0x66, 0x1F), "medium": RGBColor(0xA8, 0x7A, 0x00),
       "low": RGBColor(0x4F, 0x7A, 0xA6), "info": RGBColor(0x7D, 0x89, 0x94), "good": RGBColor(0x1F, 0x9D, 0x5C)}
GRADE = {"A": "C9F2DA", "B": "E1F2CF", "C": "FBEFC5", "D": "FFDDBF", "F": "FFC9C9", "?": "E3E7EB"}


def _shade(cell, hexcolor):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hexcolor)
    tcPr.append(shd)


def _table(doc, headers, rows, grade_col=None):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Light Grid Accent 1"
    t.alignment = WD_TABLE_ALIGNMENT.LEFT
    for i, h in enumerate(headers):
        t.rows[0].cells[i].text = h
    for r in rows:
        cells = t.add_row().cells
        for i, v in enumerate(r):
            cells[i].text = clean(v)
        if grade_col is not None and r[grade_col] in GRADE:
            _shade(cells[grade_col], GRADE[r[grade_col]])
    for row in t.rows:
        for c in row.cells:
            for p in c.paragraphs:
                for run in p.runs:
                    run.font.size = Pt(8.5)
    return t


def render(data: dict) -> bytes:
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name, st.font.size = "Calibri", Pt(10.5)
    m, s = data["meta"], data["summary"]
    p = doc.add_paragraph()
    r = p.add_run(f"{m.get('classification')}  -  " + ("share-safe copy" if m.get("redacted") else "contains your hostnames and addresses"))
    r.bold, r.font.size, r.font.color.rgb = True, Pt(8.5), RGBColor(0xA8, 0x7A, 0x00)
    doc.add_heading("15 March 2027 Readiness Report", 0)
    doc.add_paragraph(f"{clean(m.get('title'))} · generated {m['generated'][:16].replace('T', ' ')} UTC · CUTOVER v{m['version']}")
    doc.add_heading("Verdict", 1)
    bad = s["breaks"] + s["expired"]
    v = (f"{s['breaks']} endpoint(s) will show a full-page warning in Chrome and Edge on 15 March 2027." if bad else
         f"{s['renewal_trap']} endpoint(s) will break at the next renewal unless the CA chain changes." if s["renewal_trap"]
         else "Nothing in this scope breaks on 15 March 2027.")
    vr = doc.add_paragraph().add_run(v)
    vr.bold, vr.font.size = True, Pt(13)
    vr.font.color.rgb = SEV["critical"] if bad else (SEV["high"] if s["renewal_trap"] else SEV["good"])
    for line in (f"{s['renewal_trap']} renewal trap(s): fine now; the renewal breaks if it comes from the same CA.",
                 f"{s['served_p256'] + s['private_p256']} serve a P-256 CA certificate or use an internal P-256 chain.",
                 f"{s['pq_ready_pct']}% use post-quantum key exchange; {s['pq_path_broken']} have a network path that breaks it; {s['no_tls13']} have no TLS 1.3.",
                 f"{s['reachable']} of {s['endpoints']} endpoints answered; {m['days_left']} days to the cutoff at scan time."):
        doc.add_paragraph(line, style="List Bullet")
    doc.add_paragraph("From 15 March 2027 Chrome (164+) and Edge, including WebView2 apps, reject a server certificate that "
                      "chains to a Chrome Root Store root if any CA certificate in the chain uses an ECDSA P-256 key.")
    doc.add_heading("Endpoints", 1)
    rows = []
    for e in data["endpoints"]:
        path = (e.get("paths") or [{}])[0].get("certs") or e.get("chain") or []
        iss = path[1] if len(path) > 1 else {}
        rows.append([e["grade"], e["target"], e["headline"], f"{iss.get('cn', '-')} ({(iss.get('key') or {}).get('label', '-')})",
                     ((e.get("chain") or [{}])[0].get("not_after") or "-")[:10]])
    _table(doc, ["Grade", "Endpoint", "Status", "Issuing CA", "Expires"], rows, grade_col=0)
    doc.add_heading("Plan", 1)
    for ph in data.get("plan", []):
        doc.add_heading(ph["phase"] + (f" (due {ph['due']})" if ph["due"] else ""), 2)
        for it in ph["items"]:
            doc.add_paragraph(clean(it["text"]) + (f" ({it['count']} {it.get('unit', 'endpoint')}{'s' if it['count'] != 1 else ''})" if it["count"] else ""), style="List Bullet")
    doc.add_heading("Findings by endpoint", 1)
    for e in data["endpoints"]:
        fs = [f for f in e["findings"] if f["severity"] not in ("info", "good")]
        if not fs:
            continue
        doc.add_heading(f"[{e['grade']}] {clean(e['target'])}", 3)
        for f in fs:
            para = doc.add_paragraph(style="List Bullet")
            t = para.add_run(f"{f['severity'].upper()} ")
            t.bold, t.font.color.rgb = True, SEV.get(f["severity"], SEV["info"])
            para.add_run(clean(f["title"]) + ". ").bold = True
            para.add_run(clean(f["detail"]))
            if f["fix"]:
                para.add_run(" Do: ").bold = True
                para.add_run(clean(f["fix"]))
    if data.get("vendor_asks"):
        doc.add_heading("CA & vendor questions", 1)
        for a in data["vendor_asks"]:
            doc.add_heading(f"To: {clean(a['to'])}", 3)
            doc.add_paragraph(f"Subject: {clean(a['subject'])}")
            for chunk in clean(a["body"]).split("\n"):
                doc.add_paragraph(chunk)
    doc.add_heading("Method", 1)
    rs = m.get("root_store", {})
    doc.add_paragraph(f"Chrome Root Store version {rs.get('version_major')} ({rs.get('roots')} roots). Paths rebuilt like a "
                      "browser's path builder; post-quantum tested with hand-built ClientHellos (only the server's "
                      "unencrypted reply is read). Google hasn't said whether privately installed roots are exempt, so "
                      "internal P-256 chains are flagged for planning. Point-in-time check from where CUTOVER ran.")
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
