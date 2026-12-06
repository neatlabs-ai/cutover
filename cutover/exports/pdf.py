"""Printable PDF briefing (reportlab, pure Python). All data strings are XML-escaped before they
reach reportlab's paragraph markup."""
from __future__ import annotations

import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Frame, KeepTogether, NextPageTemplate, PageBreak,
                                PageTemplate, Paragraph, Spacer, Table, TableStyle)

from . import clean

W, H = LETTER
INK, INK2, INK3 = colors.HexColor("#111820"), colors.HexColor("#4a5662"), colors.HexColor("#7d8994")
RULE, PANEL, DARK = colors.HexColor("#d9dee3"), colors.HexColor("#f4f6f8"), colors.HexColor("#0b1016")
GREEN, GREEN_LT = colors.HexColor("#1f9d5c"), colors.HexColor("#3ddc84")
AMBER = colors.HexColor("#b07a00")
SEV = {"critical": colors.HexColor("#c62828"), "high": colors.HexColor("#d9661f"), "medium": colors.HexColor("#a87a00"),
       "low": colors.HexColor("#4f7aa6"), "info": INK3, "good": GREEN}
GRADE = {"A": "#1f9d5c", "B": "#6aa84f", "C": "#b8860b", "D": "#d9661f", "F": "#c62828", "?": "#7d8994"}
_MAP = {"→": "->", "…": "...", "✓": "v", "✗": "x", "–": "-", "—": "-", "’": "'", "‘": "'", "“": '"', "”": '"'}


def e(text) -> str:
    t = clean(text)
    for a, b in _MAP.items():
        t = t.replace(a, b)
    return escape(t.encode("cp1252", "replace").decode("cp1252"))


def P(text, style) -> Paragraph:
    return Paragraph(e(text), style)


S = {
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=INK, spaceAfter=8),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=13, leading=17, textColor=INK, spaceBefore=12, spaceAfter=6),
    "h3": ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=10.5, leading=14, textColor=INK, spaceBefore=8, spaceAfter=3),
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK),
    "muted": ParagraphStyle("muted", fontName="Helvetica", fontSize=8.5, leading=12, textColor=INK2),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=7.6, leading=10, textColor=INK2),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8, leading=10.4, textColor=INK),
    "cellm": ParagraphStyle("cellm", fontName="Courier", fontSize=7.4, leading=9.6, textColor=INK),
    "th": ParagraphStyle("th", fontName="Helvetica-Bold", fontSize=7.5, leading=10, textColor=INK2),
    "kv": ParagraphStyle("kv", fontName="Helvetica-Bold", fontSize=20, leading=23, textColor=INK),
    "kl": ParagraphStyle("kl", fontName="Helvetica", fontSize=7.6, leading=9.6, textColor=INK2),
    "bullet": ParagraphStyle("bullet", fontName="Helvetica", fontSize=9.2, leading=13, textColor=INK, leftIndent=12,
                             bulletIndent=0, spaceAfter=3),
}


def _table(rows, widths, header=True, extra=None):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    st = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
          ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
          ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE)]
    if header:
        st += [("BACKGROUND", (0, 0), (-1, 0), PANEL), ("LINEBELOW", (0, 0), (-1, 0), 0.8, INK3)]
    t.setStyle(TableStyle(st + (extra or [])))
    return t


def _grade(g: str) -> Paragraph:
    return Paragraph(f'<font color="{GRADE.get(g, "#7d8994")}"><b>{e(g)}</b></font>',
                     ParagraphStyle("g", fontName="Helvetica-Bold", fontSize=11, leading=13, alignment=1))


def _sev(sev: str) -> str:
    c = SEV.get(sev, INK3).hexval()[2:]
    return f'<font color="#{c}"><b>{e(sev.upper())}</b></font>'


def _banner(data) -> str:
    m = data["meta"]
    return f"{m.get('classification', 'TLP:AMBER')}  -  " + ("SHARE-SAFE COPY (ALIASES)" if m.get("redacted")
                                                             else "CONTAINS YOUR HOSTNAMES AND ADDRESSES")


def _cover(canvas, doc, data):
    m, s = data["meta"], data["summary"]
    canvas.saveState()
    canvas.setFillColor(DARK)
    canvas.rect(0, 0, W, H, stroke=0, fill=1)
    canvas.setStrokeColor(colors.HexColor("#15212c"))
    canvas.setLineWidth(1)
    for i in range(18):
        canvas.line(0, 90 + i * 16, W, 90 + i * 16)
    canvas.setFillColor(GREEN)
    canvas.rect(0, H - 26, W, 26, stroke=0, fill=1)
    canvas.rect(0, 0, W, 26, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 9)
    for y in (H - 17, 9):
        canvas.drawCentredString(W / 2, y, _banner(data))
    # brand: two bars split by a cut
    canvas.setFillColor(GREEN_LT)
    canvas.rect(66, H - 104, 26, 9, stroke=0, fill=1)
    canvas.setFillColor(colors.HexColor("#2a3a32"))
    canvas.rect(104, H - 104, 26, 9, stroke=0, fill=1)
    canvas.setStrokeColor(colors.white)
    canvas.setLineWidth(2.4)
    canvas.line(98, H - 116, 98, H - 83)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 15)
    canvas.drawString(142, H - 104, "C U T O V E R")
    canvas.setFont("Helvetica", 9)
    canvas.setFillColor(colors.HexColor("#9aa7b4"))
    canvas.drawString(142, H - 118, "P-256 CA distrust & post-quantum TLS readiness")
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 30)
    canvas.drawString(66, H - 240, "15 March 2027")
    canvas.drawString(66, H - 276, "Readiness Report")
    canvas.setFillColor(GREEN_LT)
    canvas.rect(66, H - 296, 64, 3, stroke=0, fill=1)
    canvas.setFillColor(colors.HexColor("#c9d3dc"))
    canvas.setFont("Helvetica", 11)
    canvas.drawString(66, H - 322, e(m.get("title") or "")[:80])
    canvas.setFont("Helvetica", 9)
    canvas.setFillColor(colors.HexColor("#9aa7b4"))
    canvas.drawString(66, H - 338, f"Generated {m['generated'][:16].replace('T', ' ')} UTC  -  CUTOVER v{m['version']}")
    stats = [(str(s["breaks"]), "break on 15 Mar 2027", "#ff5c5c"), (str(s["renewal_trap"]), "renewal traps", "#ff9b42"),
             (f"{s['pq_ready_pct']}%", "post-quantum in use", "#3ddc84"), (str(max(m["days_left"], 0)), "days left at scan time", "#e6edf3")]
    x = 66
    for v, lab, col in stats:
        canvas.setFillColor(colors.HexColor("#121a22"))
        canvas.roundRect(x, 150, 112, 78, 8, stroke=0, fill=1)
        canvas.setFillColor(colors.HexColor(col))
        canvas.setFont("Helvetica-Bold", 26)
        canvas.drawString(x + 12, 192, v)
        canvas.setFillColor(colors.HexColor("#9aa7b4"))
        canvas.setFont("Helvetica", 8.5)
        canvas.drawString(x + 12, 168, lab)
        x += 122
    canvas.setFillColor(colors.HexColor("#6c7a88"))
    canvas.setFont("Helvetica", 8)
    canvas.drawString(66, 120, f"{s['reachable']} of {s['endpoints']} endpoints answered. Point-in-time check from where CUTOVER ran.")
    canvas.restoreState()


def _page(canvas, doc, data):
    canvas.saveState()
    canvas.setFillColor(GREEN)
    canvas.rect(0, H - 18, W, 18, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 7.5)
    canvas.drawCentredString(W / 2, H - 12, _banner(data))
    canvas.setFillColor(INK3)
    canvas.setFont("Helvetica", 7.5)
    canvas.drawString(0.7 * inch, 0.45 * inch, f"CUTOVER v{data['meta']['version']}  -  github.com/neatlabs-ai/cutover")
    canvas.drawRightString(W - 0.7 * inch, 0.45 * inch, f"Page {doc.page}")
    canvas.restoreState()


def render(data: dict) -> bytes:
    buf = io.BytesIO()
    doc = BaseDocTemplate(buf, pagesize=LETTER, leftMargin=0.7 * inch, rightMargin=0.7 * inch, topMargin=0.65 * inch,
                          bottomMargin=0.7 * inch, title="CUTOVER readiness report", author="CUTOVER",
                          subject="P-256 CA distrust and post-quantum TLS readiness")
    fw = W - 1.4 * inch
    doc.addPageTemplates([
        PageTemplate("cover", [Frame(0, 0, W, H, id="c")], onPage=lambda c, d: _cover(c, d, data)),
        PageTemplate("body", [Frame(0.7 * inch, 0.7 * inch, fw, H - 1.35 * inch, id="b")], onPage=lambda c, d: _page(c, d, data)),
    ])
    m, s, eps = data["meta"], data["summary"], data["endpoints"]
    st: list = [NextPageTemplate("body"), PageBreak()]
    bad = s["breaks"] + s["expired"]
    verdict = (f"{s['breaks']} endpoint(s) will show a full-page warning in Chrome and Edge on 15 March 2027." if bad else
               f"{s['renewal_trap']} endpoint(s) will break at the next renewal unless the CA chain changes." if s["renewal_trap"]
               else "Nothing in this scope breaks on 15 March 2027.")
    st += [P("Verdict", S["h1"]), P(verdict, ParagraphStyle("v", parent=S["body"], fontSize=12, leading=16,
                                                             textColor=SEV["critical"] if bad else (SEV["high"] if s["renewal_trap"] else GREEN))),
           Spacer(1, 6),
           P("From 15 March 2027 Chrome (164+) and Edge, including apps built on WebView2, reject a server certificate "
             "that chains to a Chrome Root Store root if any CA certificate in the chain uses an ECDSA P-256 key. "
             "Any 90-day certificate issued from such a CA on or after 15 December 2026 is still valid on that date. "
             "Separately, browsers already offer post-quantum key exchange (X25519MLKEM768); this report shows where "
             "your servers and network accept it.", S["muted"]), Spacer(1, 10)]
    tiles = [(str(s["breaks"]), "break on 15 Mar 2027", "critical"), (str(s["renewal_trap"]), "renewal traps", "high"),
             (str(s["served_p256"] + s["private_p256"]), "P-256 CA served / internal", "medium"),
             (f"{s['pq_ready_pct']}%", "use post-quantum", "good"), (str(s["pq_path_broken"]), "PQ broken in path", "high"),
             (str(s["no_tls13"]), "no TLS 1.3", "high")]
    cells = [[Paragraph(f'<font color="{SEV[c].hexval().replace("0x", "#")}">{e(v)}</font>', S["kv"]) for v, _, c in tiles],
             [P(lab, S["kl"]) for _, lab, _ in tiles]]
    t = Table(cells, colWidths=[fw / 6] * 6)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), PANEL), ("LINEAFTER", (0, 0), (-2, -1), 2, colors.white),
                           ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, 0), 8),
                           ("BOTTOMPADDING", (0, 1), (-1, 1), 8)]))
    st += [t, Spacer(1, 12)]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "good": 5, "error": 6}
    top = sorted([x for x in eps if x["reachable"] and order.get(x["worst"], 9) <= 1], key=lambda x: order[x["worst"]])[:10]
    st.append(P("Fix these first", S["h2"]))
    if top:
        rows = [[P("Grade", S["th"]), P("Endpoint", S["th"]), P("Status", S["th"]), P("What to do", S["th"])]]
        for x in top:
            f0 = next((f for f in x["findings"] if f["severity"] in ("critical", "high")), x["findings"][0])
            rows.append([_grade(x["grade"]), P(x["target"], S["cellm"]), P(x["headline"], S["cell"]), P(f0["fix"] or f0["title"], S["cell"])])
        st.append(_table(rows, [0.5 * inch, 1.9 * inch, 1.5 * inch, fw - 3.9 * inch]))
    else:
        st.append(P("Nothing critical or high in this scope.", S["muted"]))
    if data.get("ca_owners"):
        st.append(P("Who to call", S["h2"]))
        rows = [[P("CA / issuer", S["th"]), P("Endpoints", S["th"]), P("P-256 CA keys involved", S["th"])]]
        for o in data["ca_owners"][:15]:
            rows.append([P(o["owner"], S["cell"]), P(str(len(o["endpoints"])), S["cell"]), P("; ".join(o["p256_cas"]) or "-", S["cell"])])
        st.append(_table(rows, [2.2 * inch, 0.8 * inch, fw - 3.0 * inch]))
    todo = [c for c in data.get("certificates", []) if c["status"] in ("breaks", "renewal")]
    if todo:
        st.append(P(f"Certificates to change ({len(todo)})", S["h2"]))
        rows = [[P(h, S["th"]) for h in ("15 Mar 2027", "Certificate", "Issuing CA", "Expires", "Endpoints")]]
        for c in todo[:40]:
            rows.append([Paragraph(_sev("critical" if c["status"] == "breaks" else "high"), S["cell"]), P(c["cn"], S["cellm"]),
                         P(f"{c['issuer']} ({c['issuer_key']})", S["cell"]), P(c["not_after"][:10], S["cell"]),
                         P(str(len(c["endpoints"])), S["cell"])])
        st.append(_table(rows, [0.9 * inch, 2.0 * inch, fw - 4.55 * inch, 0.85 * inch, 0.8 * inch]))
    st += [CondPageBreak(3 * inch), P("All endpoints", S["h2"])]
    rows = [[P(h, S["th"]) for h in ("", "Endpoint", "Status", "15 Mar 2027", "Post-quantum", "Issuing CA", "Expires")]]
    for x in eps:
        path = (x.get("paths") or [{}])[0].get("certs") or x.get("chain") or []
        iss = path[1] if len(path) > 1 else {}
        leaf = (x.get("chain") or [{}])[0]
        rows.append([_grade(x["grade"]), P(x["target"], S["cellm"]), P(x["headline"], S["cell"]),
                     P(str(x.get("facts", {}).get("deadline", "-")), S["cell"]), P(str(x.get("facts", {}).get("pq", "-")), S["cell"]),
                     P(f"{iss.get('cn', '-')} ({(iss.get('key') or {}).get('label', '-')})", S["cell"]),
                     P((leaf.get("not_after") or "-")[:10], S["cell"])])
    st.append(_table(rows, [0.35 * inch, 1.65 * inch, 1.35 * inch, 0.8 * inch, 0.95 * inch, fw - 5.85 * inch, 0.75 * inch]))
    st += [PageBreak(), P("Plan", S["h1"])]
    for ph in data.get("plan", []):
        block = [P(ph["phase"] + (f"  (due {ph['due']})" if ph["due"] else ""), S["h3"])]
        for it in ph["items"]:
            unit = it.get("unit", "endpoint") + ("s" if it["count"] != 1 else "")
            txt = e(it["text"]) + (f' <font color="#7d8994">({it["count"]} {unit})</font>' if it["count"] else "")
            block.append(Paragraph(txt, S["bullet"], bulletText="\u2022"))
        st.append(KeepTogether(block))
    st += [PageBreak(), P("Endpoint detail", S["h1"]),
           P("Endpoints with something to fix. Each shows the findings and the certificate path a browser would use.", S["muted"])]
    shown = 0
    for x in eps:
        fs = [f for f in x["findings"] if f["severity"] not in ("info", "good")]
        if not fs or shown >= 60:
            continue
        shown += 1
        block = [Paragraph(f'<font color="{GRADE.get(x["grade"], "#7d8994")}"><b>[{e(x["grade"])}]</b></font> {e(x["target"])}  -  {e(x["headline"])}', S["h3"])]
        for f in fs:
            block.append(Paragraph(f"{_sev(f['severity'])}  <b>{e(f['title'])}</b>. {e(f['detail'])}"
                                   + (f" <b>Do:</b> {e(f['fix'])}" if f["fix"] else ""), S["cell"]))
            block.append(Spacer(1, 2))
        path = (x.get("paths") or [{}])[0].get("certs") or []
        if path:
            chain = "  >  ".join(f"{c['cn']} ({c['key']['label']})" for c in path)
            block.append(Paragraph(f'<font color="#4a5662">Path: {e(chain)}</font>', S["small"]))
        block.append(Spacer(1, 6))
        st.append(KeepTogether(block))
    if not shown:
        st.append(P("No endpoint needs action.", S["muted"]))
    st += [PageBreak(), P("Method", S["h1"])]
    rs = m.get("root_store", {})
    for line in (
        f"Chrome Root Store version {rs.get('version_major')} ({rs.get('roots')} roots), bundled from Chromium source. "
        f"P-256 roots in it: {', '.join(r['cn'] for r in rs.get('p256_roots', [])) or 'none'}.",
        "Chains are rebuilt the way a browser's path builder does it (issuer name, key identifiers, signature check), "
        "downloading missing intermediates from the CA's published address when needed.",
        "Post-quantum results come from hand-built TLS ClientHellos: browser-like (X25519MLKEM768 + X25519), "
        "post-quantum only, a classic hello padded to the same size (to tell server support from network-path "
        "breakage), and ML-KEM-1024 groups. Only the server's unencrypted reply is read.",
        "Google hasn't said whether privately installed roots are exempt from the March rule; internal P-256 chains are "
        "flagged for planning, not as certain breakage.",
        f"Ran with Python {m.get('python')} / {m.get('openssl')} on {m.get('host_os')}; timeout {m['options']['timeout']} s.",
    ):
        st += [P(line, S["body"]), Spacer(1, 5)]
    st.append(Spacer(1, 8))
    st.append(P(f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')} UTC. A point-in-time check, not a guarantee.", S["small"]))
    doc.build(st)
    return buf.getvalue()
