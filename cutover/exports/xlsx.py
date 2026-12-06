"""Excel workbook: Summary, Endpoints, Findings, Certificates, Handshakes, Plan, CA asks, Inventory."""
from __future__ import annotations

import io

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from . import cell, findings_rows

HEAD = PatternFill("solid", fgColor="0B1016")
HFONT = Font(bold=True, color="FFFFFF")
GRADE_FILL = {"A": "C9F2DA", "B": "E1F2CF", "C": "FBEFC5", "D": "FFDDBF", "F": "FFC9C9", "?": "E3E7EB"}
SEV_FILL = {"critical": "FFC9C9", "high": "FFDDBF", "medium": "FBEFC5", "low": "DCE9FA", "good": "C9F2DA"}


def _sheet(wb, title, headers, rows, widths=None, grade_col=None, sev_col=None):
    ws = wb.create_sheet(title)
    ws.append(headers)
    for c in ws[1]:
        c.fill, c.font = HEAD, HFONT
        c.alignment = Alignment(vertical="center")
    for r in rows:
        ws.append([cell(v) if isinstance(v, str) else v for v in r])
    for i, w in enumerate(widths or [18] * len(headers), 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "A2"
    if rows:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{len(rows) + 1}"
    for row in ws.iter_rows(min_row=2):
        for c in row:
            c.alignment = Alignment(wrap_text=True, vertical="top")
        if grade_col is not None:
            g = row[grade_col].value
            if g in GRADE_FILL:
                row[grade_col].fill = PatternFill("solid", fgColor=GRADE_FILL[g])
        if sev_col is not None:
            s = row[sev_col].value
            if s in SEV_FILL:
                row[sev_col].fill = PatternFill("solid", fgColor=SEV_FILL[s])
    return ws


def render(data: dict) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    m, s = data["meta"], data["summary"]
    ws.append(["CUTOVER readiness report"])
    ws["A1"].font = Font(bold=True, size=16)
    rows = [("Classification", m.get("classification")), ("Title", m.get("title")), ("Generated (UTC)", m["generated"]),
            ("Days to 15 Mar 2027 at scan time", m["days_left"]), ("Endpoints", s["endpoints"]), ("Answered", s["reachable"]),
            ("Break on 15 Mar 2027", s["breaks"]), ("Renewal trap", s["renewal_trap"]), ("Serve a P-256 CA cert", s["served_p256"]),
            ("Internal P-256 chain", s["private_p256"]), ("Unknown/internal root", s["untrusted"]), ("Expired", s["expired"]),
            ("Post-quantum in use", s["pq_yes"]), ("PQ supported, not preferred", s["pq_supported"]), ("No PQ", s["pq_no"]),
            ("PQ broken in path", s["pq_path_broken"]), ("No TLS 1.3", s["no_tls13"]), ("Deadline-ready %", s["deadline_ready_pct"]),
            ("PQ-ready %", s["pq_ready_pct"]), ("Chrome Root Store version", m["root_store"].get("version_major")),
            ("CUTOVER version", m["version"])]
    for k, v in rows:
        ws.append([k, cell(v) if isinstance(v, str) else v])
    ws.column_dimensions["A"].width, ws.column_dimensions["B"].width = 34, 60
    eps = []
    for e in data["endpoints"]:
        path = (e.get("paths") or [{}])[0].get("certs") or e.get("chain") or []
        iss = path[1] if len(path) > 1 else {}
        leaf = (e.get("chain") or [{}])[0]
        eps.append([e.get("id", ""), e["grade"], e["target"], e["headline"], e.get("facts", {}).get("deadline", ""),
                    e.get("facts", {}).get("pq", ""), e.get("tls", {}).get("best_version", ""), e.get("tls", {}).get("browser_group", ""),
                    iss.get("cn", ""), (iss.get("key") or {}).get("label", ""), (leaf.get("key") or {}).get("label", ""),
                    (leaf.get("not_after") or "")[:10], ", ".join(e.get("ips", [])), e.get("error") or ""])
    _sheet(wb, "Endpoints", ["ID", "Grade", "Endpoint", "Status", "15 Mar 2027", "Post-quantum", "TLS", "Key exchange",
                             "Issuing CA", "CA key", "Server key", "Expires", "Addresses", "Error"], eps,
           [7, 7, 34, 30, 14, 18, 9, 18, 28, 13, 13, 11, 22, 30], grade_col=1)
    fr = findings_rows(data)
    _sheet(wb, "Findings", ["Endpoint", "Grade", "Severity", "Code", "Title", "Detail", "Do"],
           [[r["endpoint"], r["grade"], r["severity"], r["code"], r["title"], r["detail"], r["fix"]] for r in fr],
           [32, 7, 10, 16, 36, 70, 60], grade_col=1, sev_col=2)
    certs = []
    for e in data["endpoints"]:
        path = (e.get("paths") or [{}])[0]
        for i, c in enumerate(path.get("certs") or e.get("chain") or []):
            certs.append([e["target"], i, c.get("role", ""), c["cn"], c.get("org", ""), c["key"]["label"],
                          "yes" if (c["p256"] and c["is_ca"]) else "", c["sig_alg"], c["not_before"][:10], c["not_after"][:10],
                          "yes" if c["valid_on_deadline"] else "", c.get("source", ""), path.get("store", ""), c["sha256"]])
    _sheet(wb, "Certificates", ["Endpoint", "#", "Role", "Name", "Org", "Key", "P-256 CA key", "Signature", "From", "To",
                                "Valid on 15 Mar 2027", "Source", "Anchor store", "SHA-256"], certs,
           [30, 4, 12, 30, 20, 13, 11, 22, 11, 11, 10, 10, 11, 66])
    uc = [[c["status"], c["cn"], ", ".join(c.get("sans", [])), c["issuer"], c["issuer_key"], ", ".join(c["p256_cas"]),
           c["key"], c["not_after"][:10], len(c["endpoints"]), ", ".join(c["endpoints"][:30]), ""] for c in data.get("certificates", [])]
    _sheet(wb, "To replace", ["15 Mar 2027", "Certificate", "Names (first 8)", "Issuing CA", "CA key", "P-256 CAs in path",
                              "Server key", "Expires", "Endpoints", "Which", "Status"], uc,
           [13, 30, 40, 28, 13, 30, 12, 11, 9, 50, 12])
    hs = []
    for e in data["endpoints"]:
        for n, p in (e.get("probes") or {}).items():
            hs.append([e["target"], n, p.get("hello_bytes"), p.get("outcome"), p.get("alert") or "", p.get("version") or "",
                       p.get("group") or "", p.get("ms")])
    _sheet(wb, "Handshakes", ["Endpoint", "Test", "Hello bytes", "Result", "Alert", "Version", "Group", "ms"], hs,
           [32, 12, 11, 13, 20, 10, 22, 8])
    pl = [[ph["phase"], ph["due"], it["text"], it["count"], ", ".join(it["endpoints"]), it.get("owner", ""), ""]
          for ph in data.get("plan", []) for it in ph["items"]]
    _sheet(wb, "Plan", ["Phase", "Due", "Action", "Endpoints", "Which", "Owner", "Status"], pl, [26, 11, 70, 10, 50, 26, 12])
    va = [[a["to"], a["subject"], a["endpoints"], a["body"]] for a in data.get("vendor_asks", [])]
    _sheet(wb, "CA asks", ["To", "Subject", "Endpoints", "Message"], va, [34, 50, 10, 100])
    if data.get("inventory"):
        inv = [[f["category"], f["severity"], f["title"], f["path"], f.get("line") or "", f["detail"], f.get("fix") or ""]
               for f in data["inventory"]["findings"]]
        _sheet(wb, "Inventory", ["Category", "Severity", "Title", "Path", "Line", "Detail", "Do"], inv,
               [16, 10, 40, 50, 6, 60, 50], sev_col=1)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
