"""Every export is rendered from the same report dict. Pass a share-safe dict and every format is
share-safe.

Output safety:
- HTML: strict CSP (no network, only CUTOVER's own hash-pinned script/style); data embedded as inert
  JSON and written with textContent only.
- CSV / Excel: cells that start like a formula are stored as text.
- PDF / Word: text is escaped / control characters stripped.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
from importlib import resources

FORMATS = {
    "html": ("Interactive report", "text/html", "html", "The full report. Opens in any browser, works offline."),
    "pdf": ("PDF report", "application/pdf", "pdf", "Printable briefing: verdict, what breaks, plan, endpoint detail."),
    "docx": ("Word report", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx",
             "Editable report for leadership, clients or change boards."),
    "xlsx": ("Excel workbook", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx",
             "Endpoints, findings, certificates, handshake tests and the plan on separate sheets."),
    "cbom": ("CycloneDX CBOM", "application/json", "cbom.json",
             "Cryptographic bill of materials (CycloneDX 1.6) for Dependency-Track and federal inventories."),
    "md": ("Markdown", "text/markdown", "md", "For tickets, wikis and GitHub issues."),
    "letters": ("CA & vendor letters", "text/markdown", "letters.md", "The ready-to-send questions, one per CA/vendor."),
    "csv": ("Findings CSV", "text/csv", "csv", "One row per finding, for spreadsheets, SIEM or ticket import."),
    "json": ("Full JSON", "application/json", "json", "Everything, machine-readable. Use it with 'cutover diff'."),
}
ORDER = ["html", "pdf", "docx", "xlsx", "cbom", "md", "letters", "csv", "json"]
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


def clean(v) -> str:
    return _CTRL.sub("", "" if v is None else str(v))


def cell(v) -> str:
    s = clean(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def available() -> dict[str, bool]:
    ok = {k: True for k in FORMATS}
    for fmt, mod in (("pdf", "reportlab"), ("xlsx", "openpyxl"), ("docx", "docx")):
        try:
            __import__(mod)
        except ImportError:
            ok[fmt] = False
    return ok


def filename(data: dict, fmt: str) -> str:
    stamp = (data["meta"].get("generated") or "")[:16].replace(":", "").replace("T", "-")
    mode = "share-safe" if data["meta"].get("redacted") else "full"
    return f"cutover-{stamp}-{mode}.{FORMATS[fmt][2]}"


def _asset(name: str) -> str:
    return resources.files("cutover.assets").joinpath(name).read_text(encoding="utf-8")


def _sha(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def safe_json(obj) -> str:
    return (json.dumps(obj, ensure_ascii=False, default=str)
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def render_html(data: dict) -> tuple[str, str]:
    style, script = _asset("report.css"), _asset("report.js")
    csp = (f"default-src 'none'; script-src {_sha(script)}; style-src {_sha(style)}; img-src data:; "
           "base-uri 'none'; form-action 'none'")
    page = _asset("report.html")
    page = page.replace("__CSP__", csp).replace("__STYLE__", style).replace("__SCRIPT__", script)
    return page.replace("__DATA__", safe_json(data)), csp


def findings_rows(data: dict) -> list[dict]:
    rows = []
    for e in data["endpoints"]:
        leaf = (e.get("chain") or [{}])[0]
        path = (e.get("paths") or [{}])[0].get("certs") or e.get("chain") or []
        issuer = path[1] if len(path) > 1 else {}
        base = {"endpoint": e["target"], "grade": e["grade"], "status": e["headline"],
                "deadline": e.get("facts", {}).get("deadline", ""), "post_quantum": e.get("facts", {}).get("pq", ""),
                "tls": e.get("tls", {}).get("best_version", ""), "issuing_ca": issuer.get("cn", ""),
                "issuing_ca_key": (issuer.get("key") or {}).get("label", ""), "expires": (leaf.get("not_after") or "")[:10]}
        if not e["findings"]:
            rows.append({**base, "severity": "error" if not e["reachable"] else "", "code": "",
                         "title": e.get("error") or "", "detail": "", "fix": ""})
        for f in e["findings"]:
            rows.append({**base, "severity": f["severity"], "code": f["code"], "title": f["title"],
                         "detail": f["detail"], "fix": f["fix"]})
    return rows


def to_csv(data: dict) -> str:
    rows = findings_rows(data)
    buf = io.StringIO()
    cols = ["endpoint", "grade", "status", "severity", "code", "title", "detail", "fix", "deadline", "post_quantum",
            "tls", "issuing_ca", "issuing_ca_key", "expires"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow({k: cell(r.get(k, "")) for k in cols})
    if data.get("inventory"):
        buf.write("\n")
        w2 = csv.writer(buf)
        w2.writerow(["inventory_category", "severity", "title", "path", "line", "detail", "fix"])
        for f in data["inventory"]["findings"]:
            w2.writerow([cell(f["category"]), cell(f["severity"]), cell(f["title"]), cell(f["path"]),
                         cell(f.get("line") or ""), cell(f["detail"]), cell(f.get("fix") or "")])
    return buf.getvalue()


def _md_esc(s) -> str:
    return clean(s).replace("|", "\\|").replace("\n", " ")


def to_md(data: dict) -> str:
    m, s = data["meta"], data["summary"]
    if data.get("kind", "scan") != "scan":
        return _md_other(data)
    out = [f"# CUTOVER report: {m.get('title')}", "",
           f"**{m.get('classification')}** · generated {m['generated']} · CUTOVER v{m['version']} · "
           f"{m['days_left']} days to 15 March 2027 (as of the scan)", "",
           "## Summary", "",
           f"- **{s['breaks']}** endpoint(s) break in Chrome/Edge on 15 March 2027",
           f"- **{s['renewal_trap']}** renewal trap(s) (fine now, the renewal breaks if it comes from the same CA)",
           f"- **{s['served_p256'] + s['private_p256']}** serve a P-256 CA certificate or use an internal P-256 chain",
           f"- **{s['pq_ready_pct']}%** use post-quantum key exchange; **{s['pq_path_broken']}** have a path that breaks it; "
           f"**{s['no_tls13']}** have no TLS 1.3",
           f"- {s['reachable']} of {s['endpoints']} endpoints answered", "",
           "## Endpoints", "", "| Grade | Endpoint | Status | 15 Mar 2027 | Post-quantum | Issuing CA | Expires |",
           "|---|---|---|---|---|---|---|"]
    for e in data["endpoints"]:
        path = (e.get("paths") or [{}])[0].get("certs") or e.get("chain") or []
        iss = path[1] if len(path) > 1 else {}
        leaf = (e.get("chain") or [{}])[0]
        out.append(f"| {e['grade']} | `{_md_esc(e['target'])}` | {_md_esc(e['headline'])} | "
                   f"{_md_esc(e.get('facts', {}).get('deadline', '-'))} | {_md_esc(e.get('facts', {}).get('pq', '-'))} | "
                   f"{_md_esc(iss.get('cn', '-'))} ({_md_esc((iss.get('key') or {}).get('label', '-'))}) | {(leaf.get('not_after') or '-')[:10]} |")
    certs = [c for c in data.get("certificates", []) if c["status"] in ("breaks", "renewal", "private-p256")]
    if certs:
        out += ["", "## Certificates to change", "", "| 15 Mar 2027 | Certificate | Issuing CA | Expires | Endpoints |", "|---|---|---|---|---|"]
        for c in certs:
            out.append(f"| {c['status']} | `{_md_esc(c['cn'])}` | {_md_esc(c['issuer'])} ({_md_esc(c['issuer_key'])}) | "
                       f"{c['not_after'][:10]} | {len(c['endpoints'])} |")
    out += ["", "## Findings", ""]
    for e in data["endpoints"]:
        fs = [f for f in e["findings"] if f["severity"] not in ("good", "info")]
        if not fs:
            continue
        out.append(f"### `{_md_esc(e['target'])}` - grade {e['grade']}")
        for f in fs:
            out.append(f"- **[{f['severity'].upper()}] {_md_esc(f['title'])}** ({f['code']}). {_md_esc(f['detail'])}"
                       + (f" **Do:** {_md_esc(f['fix'])}" if f["fix"] else ""))
        out.append("")
    out += ["## Plan", ""]
    for ph in data.get("plan", []):
        out.append(f"### {ph['phase']}" + (f" (due {ph['due']})" if ph["due"] else ""))
        for it in ph["items"]:
            out.append(f"- [ ] {_md_esc(it['text'])}" + (f" _({it['count']} {it.get('unit', 'endpoint')}{'s' if it['count'] != 1 else ''})_" if it["count"] else ""))
        out.append("")
    if data.get("inventory"):
        out += ["## Inventory", ""]
        for f in data["inventory"]["findings"][:300]:
            if f["severity"] in ("info",) and f["category"] == "code":
                continue
            out.append(f"- [{f['severity'].upper()}] {_md_esc(f['title'])} - `{_md_esc(f['path'])}{':' + str(f['line']) if f.get('line') else ''}` {_md_esc(f['detail'])}")
        out.append("")
    out.append("_Point-in-time check from where CUTOVER ran. github.com/neatlabs-ai/cutover_")
    return "\n".join(out) + "\n"


def _md_other(data: dict) -> str:
    m = data["meta"]
    out = [f"# CUTOVER {data['kind']}: {m.get('title')}", "", f"**{m.get('classification')}** · generated {m['generated']}", ""]
    if data.get("inventory"):
        inv = data["inventory"]
        out += ["| Severity | Category | Title | Where | Detail |", "|---|---|---|---|---|"]
        for f in inv["findings"]:
            where = f"{f['path']}:{f['line']}" if f.get("line") else f["path"]
            out.append(f"| {f['severity']} | {f['category']} | {_md_esc(f['title'])} | `{_md_esc(where)}` | {_md_esc(f['detail'])} |")
    if data.get("egress"):
        eg = data["egress"]
        out += [f"**{eg['summary']}**", ""]
        for r in eg["sites"]:
            out.append(f"- `{r['site']}`: {_md_esc(r['verdict'])} {_md_esc(' '.join(r['notes']))}")
    return "\n".join(out) + "\n"


SCAN_ONLY = {"pdf", "docx", "cbom", "letters"}


def formats_for(data: dict) -> list[str]:
    ok = available()
    return [f for f in ORDER if ok.get(f) and (data.get("kind", "scan") == "scan" or f not in SCAN_ONLY)]


def to_letters(data: dict) -> str:
    out = [f"# CA & vendor questions ({data['meta']['generated'][:10]})", ""]
    if not data.get("vendor_asks"):
        out.append("No CA or vendor questions needed for this scope.")
    for a in data.get("vendor_asks", []):
        out += [f"## To: {a['to']}", "", f"**Subject:** {a['subject']}", "", "```text", a["body"], "```", ""]
    return "\n".join(out)


def render(data: dict, fmt: str) -> tuple[bytes, str, str]:
    if fmt not in FORMATS:
        raise ValueError(f"unknown format {fmt}")
    mime, name = FORMATS[fmt][1], filename(data, fmt)
    if fmt == "html":
        return render_html(data)[0].encode("utf-8"), name, mime
    if fmt == "json":
        return json.dumps(data, indent=2, default=str).encode("utf-8"), name, mime
    if fmt == "csv":
        return ("\ufeff" + to_csv(data)).encode("utf-8"), name, mime
    if fmt == "md":
        return to_md(data).encode("utf-8"), name, mime
    if fmt == "letters":
        return to_letters(data).encode("utf-8"), name, mime
    if fmt == "cbom":
        from .. import cbom
        return json.dumps(cbom.build(data), indent=2).encode("utf-8"), name, mime
    if fmt == "pdf":
        from . import pdf
        return pdf.render(data), name, mime
    if fmt == "xlsx":
        from . import xlsx
        return xlsx.render(data), name, mime
    if fmt == "docx":
        from . import docx as d
        return d.render(data), name, mime
    raise ValueError(fmt)
