"""Share-safe copies: your hostnames, IP addresses, certificate names and internal CA names are
swapped for stable aliases (host-01.example, 10.x -> ip-01, internal-ca-01). Public CA names stay,
because they're what your CA and peers need to see. Fingerprints and serials of your own
certificates are dropped (CT logs could map them back to you)."""
from __future__ import annotations

import copy
import ipaddress
import json
import re


NAME_TOKEN = re.compile(r"(?<![\w-])(\*\.)?([A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?)*)(?![\w-])")
V4_TOKEN = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d]|\.\d)")
V6_TOKEN = re.compile(r"(?i)(?<![0-9a-f:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![0-9a-f]|:[0-9a-f]*:)")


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
    # Find every IP- or hostname-shaped token once and look it up, instead of one giant alternation of
    # all names (which took hours once certificates listed tens of thousands of SANs).
    names = {k.lower(): v for k, v in hosts.items()}
    v4 = {k: v for k, v in ips.items() if ":" not in k}
    v6 = {k.lower(): v for k, v in ips.items() if ":" in k}
    if v6:
        def _v6(m):
            return v6.get(m.group(0).lower(), m.group(0))
        blob = V6_TOKEN.sub(_v6, blob)
    if v4:
        blob = V4_TOKEN.sub(lambda m: v4.get(m.group(0), m.group(0)), blob)
    if names:
        def _name(m):
            star, tok = m.group(1) or "", m.group(2)
            if tok.lower() in names:  # the common case: the whole token is one known name
                return names[tok.lower()]
            labels = tok.split(".")
            low = [x.lower() for x in labels]
            out, i, changed = [], 0, False
            while i < len(labels):  # longest known name starting at each label, left to right
                hit = next((j for j in range(len(labels), i, -1) if ".".join(low[i:j]) in names), None)
                if hit:
                    out.append(names[".".join(low[i:hit])])
                    i, changed = hit, True
                else:
                    out.append(labels[i])
                    i += 1
            return star + ".".join(out) if changed else m.group(0)
        blob = NAME_TOKEN.sub(_name, blob)
    for real, alias in sorted(cas.items(), key=lambda kv: -len(kv[0])):
        blob = blob.replace(json.dumps(real)[1:-1], alias)
    out = json.loads(blob)
    out["meta"]["classification"] = "TLP:GREEN"
    out["meta"]["redacted"] = True
    out["meta"]["title"] = "CUTOVER scan (share-safe)"
    return out
