"""Compare two scans: what got fixed, what regressed (e.g. a renewal that landed back on P-256)."""
from __future__ import annotations

from .assess import GRADE_ORDER, SEV_ORDER


def _key(e: dict) -> str:
    return f"{e['host']}|{e['port']}|{e.get('sni') or ''}|{e.get('starttls') or ''}"


def _gi(g: str) -> int:
    return GRADE_ORDER.index(g) if g in GRADE_ORDER else 9


def compare(old: dict, new: dict) -> dict:
    o = {_key(e): e for e in old["endpoints"]}
    n = {_key(e): e for e in new["endpoints"]}
    changes, regressions, fixes = [], [], []
    for k in sorted(set(o) | set(n)):
        a, b = o.get(k), n.get(k)
        if a is None:
            changes.append({"target": b["target"], "change": "new endpoint", "from": None, "to": b["grade"],
                            "added": [f["code"] for f in b["findings"]], "removed": []})
            continue
        if b is None:
            changes.append({"target": a["target"], "change": "no longer in scope", "from": a["grade"], "to": None,
                            "added": [], "removed": []})
            continue
        fa = {f["code"]: f for f in a["findings"]}
        fb = {f["code"]: f for f in b["findings"]}
        added = [c for c in fb if c not in fa]
        removed = [c for c in fa if c not in fb]
        cert_changed = (a.get("chain") or [{}])[0].get("sha256") != (b.get("chain") or [{}])[0].get("sha256")
        if not added and not removed and a["grade"] == b["grade"] and not cert_changed:
            continue
        kind = "better" if _gi(b["grade"]) < _gi(a["grade"]) else ("worse" if _gi(b["grade"]) > _gi(a["grade"]) else "changed")
        row = {"target": b["target"], "change": kind, "from": a["grade"], "to": b["grade"], "added": added,
               "removed": removed, "certificate_replaced": cert_changed}
        changes.append(row)
        if any(SEV_ORDER[fb[c]["severity"]] <= 1 for c in added):
            regressions.append(row)
        if any(SEV_ORDER[fa[c]["severity"]] <= 1 for c in removed):
            fixes.append(row)
    return {"old": old["meta"]["generated"], "new": new["meta"]["generated"], "changes": changes,
            "regressions": regressions, "fixes": fixes,
            "summary": {"old": old["summary"], "new": new["summary"]}}


def to_text(d: dict) -> str:
    lines = [f"CUTOVER diff  {d['old']}  ->  {d['new']}", ""]
    so, sn = d["summary"]["old"], d["summary"]["new"]
    for k, label in (("breaks", "Break on 15 Mar 2027"), ("renewal_trap", "Renewal trap"),
                     ("pq_yes", "Post-quantum in use"), ("pq_path_broken", "PQ path broken")):
        lines.append(f"  {label:<24} {so.get(k, 0):>4} -> {sn.get(k, 0):<4}")
    lines.append("")
    if not d["changes"]:
        lines.append("  No changes.")
    for c in d["changes"]:
        mark = {"better": "+", "worse": "!", "new endpoint": "*", "no longer in scope": "-"}.get(c["change"], "~")
        extra = []
        if c["added"]:
            extra.append("new: " + ", ".join(c["added"]))
        if c["removed"]:
            extra.append("gone: " + ", ".join(c["removed"]))
        if c.get("certificate_replaced"):
            extra.append("certificate replaced")
        lines.append(f"  {mark} {c['target']}  {c['from'] or '-'} -> {c['to'] or '-'}  {'; '.join(extra)}")
    if d["regressions"]:
        lines += ["", f"  {len(d['regressions'])} regression(s) with new high/critical findings."]
    return "\n".join(lines)
