"""Share-safe copies: your hostnames, IP addresses, certificate names and internal CA names are
swapped for stable aliases (host-01.example, 10.x -> ip-01, internal-ca-01). Public CA names stay,
because they're what your CA and peers need to see. Fingerprints and serials of your own
certificates are dropped (CT logs could map them back to you)."""
from __future__ import annotations

import copy
import ipaddress
import json
import re


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def share_safe(report: dict) -> dict:
    r = copy.deepcopy(report)
    hosts: dict[str, str] = {}
    ips: dict[str, str] = {}
    cas: dict[str, str] = {}

    def host_alias(h: str) -> str:
        if not h:
            return h
        key = h.lower().lstrip("*.")
        if _is_ip(key):
            return ips.setdefault(key, f"ip-{len(ips) + 1:02d}")
        return hosts.setdefault(key, f"host-{len(hosts) + 1:02d}.example")

    for e in r["endpoints"]:
        for ip in e.get("ips", []):
            host_alias(ip)
        host_alias(e.get("host", ""))
        if e.get("sni"):
            host_alias(e["sni"])
        private = e.get("facts", {}).get("anchor_store") in ("local", "extra", "none", None)
        for chain in [e.get("chain", [])] + [p.get("certs", []) for p in e.get("paths", [])]:
            for c in chain:
                if c.get("role") == "leaf" or c.get("source") == "presented" and not c.get("is_ca"):
                    for n in c.get("sans", []):
                        host_alias(n)
                    host_alias(c.get("cn", ""))
                    c["sha256"] = c["spki_sha256"] = c["serial"] = "(removed)"
                    c["subject"] = "CN=" + host_alias(c.get("cn", ""))
                    c["org"] = ""
                elif private:
                    for k in ("cn", "subject"):
                        v = c.get(k)
                        if v:
                            cas.setdefault(v, f"internal-ca-{len(cas) + 1:02d}")
                if private:
                    for k in ("issuer_cn", "issuer"):
                        v = c.get(k)
                        if v and v in cas:
                            c[k] = cas[v]
                    for k in ("cn", "subject"):
                        if c.get(k) in cas:
                            c[k] = cas[c[k]]
                    c["aia_issuers"] = []
    r["meta"]["aia_fetches"] = []
    r["meta"]["scope_notes"] = []
    r["meta"]["options"]["ca_bundles"] = [f"bundle-{i + 1}" for i, _ in enumerate(r["meta"]["options"].get("ca_bundles", []))]
    blob = json.dumps(r)
    # one pass per kind (a regex alternation), not one pass per name: stays fast for thousands of endpoints
    names = {k.lower(): v for k, v in hosts.items()}
    v4 = {k: v for k, v in ips.items() if ":" not in k}
    v6 = {k.lower(): v for k, v in ips.items() if ":" in k}

    def alt(keys):
        return "|".join(re.escape(k) for k in sorted(keys, key=len, reverse=True))
    if v6:
        blob = re.sub(r"(?i)(?<![0-9a-f:])(" + alt(v6) + r")(?![0-9a-f]|:[0-9a-f]*:)", lambda m: v6[m.group(1).lower()], blob)
    if v4:
        blob = re.sub(r"(?<![\d.])(" + alt(v4) + r")(?![\d]|\.\d)", lambda m: v4[m.group(1)], blob)
    if names:
        blob = re.sub(r"(?i)(?<![\w-])(?:\*\.)?(" + alt(names) + r")(?![\w-])", lambda m: names[m.group(1).lower()], blob)
    for real, alias in sorted(cas.items(), key=lambda kv: -len(kv[0])):
        blob = blob.replace(json.dumps(real)[1:-1], alias)
    out = json.loads(blob)
    out["meta"]["classification"] = "TLP:GREEN"
    out["meta"]["redacted"] = True
    out["meta"]["title"] = "CUTOVER scan (share-safe)"
    return out
