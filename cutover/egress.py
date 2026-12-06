"""Egress check: does YOUR network let post-quantum TLS through, and does something re-sign it?

Connects to a few big public sites that are known to use X25519MLKEM768 (or ones you name) the
same way a browser would. If the browser-size hello fails here but works elsewhere, a device in
your path breaks it. If the certificate you get back doesn't chain to the Chrome Root Store,
something is intercepting TLS (inspection proxy, antivirus, captive portal) - and if that
interception CA uses a P-256 key, it's on your March list too."""
from __future__ import annotations

from . import assess, fetch, paths, rootstore, tlsprobe
from .certs import Cert

DEFAULT_SITES = ["www.google.com", "www.cloudflare.com"]


def check(sites: list[str] | None = None, timeout: float = 8.0, include_local: bool = True) -> dict:
    sites = sites or DEFAULT_SITES
    store = rootstore.load(include_local=include_local)
    rows = []
    for host in sites:
        host = host.strip().lower()
        row = {"site": host, "probes": {}, "verdict": "", "intercepted": None, "interceptor": None, "notes": []}
        probes = {}
        for name in ("classic", "browser"):
            probes[name] = tlsprobe.probe(host, 443, host, name, timeout=timeout,
                                          **tlsprobe.PROBES[name])
        if not probes["browser"].answered and probes["classic"].answered:
            probes["padded"] = tlsprobe.probe(host, 443, host, "padded", timeout=timeout,
                                              pad_to=probes["browser"].hello_bytes, **tlsprobe.PROBES["classic"])
        row["probes"] = {k: v.as_dict() for k, v in probes.items()}
        ders, info = fetch.presented_chain(host, 443, host, None, timeout, probes["classic"])
        certs = []
        for d in ders:
            try:
                certs.append(Cert.from_der(d))
            except Exception:  # noqa: BLE001
                pass
        if certs:
            cps = paths.build(certs[0], certs[1:], store, None)
            best = cps[0] if cps else None
            if best and best.store == "chrome":
                row["intercepted"] = False
            else:
                row["intercepted"] = True
                last = (best.certs[-1] if best else certs[-1])
                d = last.describe()
                row["interceptor"] = {"cn": d["cn"], "org": d["org"], "key": d["key"]["label"],
                                      "p256": any(c.is_p256 for c in (best.certs[1:] if best else certs[1:])),
                                      "store": best.store if best else "none"}
        pf, facts = assess.pq_findings(probes)
        row["pq"] = facts.get("pq")
        if not probes["classic"].answered and not probes["browser"].answered:
            row["verdict"] = f"Couldn't reach {host} ({probes['classic'].outcome})"
        elif facts.get("path_broken"):
            row["verdict"] = "Your network path breaks the post-quantum hello"
        elif facts.get("pq") == "yes" and row["intercepted"]:
            row["verdict"] = "Intercepted: post-quantum reaches the inspection device; CUTOVER can't see past it"
        elif facts.get("pq") == "yes":
            row["verdict"] = "Post-quantum key exchange gets through"
        else:
            row["verdict"] = ("Post-quantum stripped on the way (got " + str(probes["browser"].group) + ")"
                              if row["intercepted"] else f"No post-quantum with {host} (got {probes['browser'].group})")
        if row["intercepted"]:
            row["notes"].append("TLS is being intercepted: the certificate doesn't chain to Chrome's root store "
                                f"(issued by {row['interceptor']['cn']}, {row['interceptor']['key']}).")
            if row["interceptor"]["p256"]:
                row["notes"].append("The interception CA uses a P-256 key. Ask the vendor how to move it to P-384/RSA.")
        rows.append(row)
    bad = [r for r in rows if r["pq"] in ("path-broken",) or r["intercepted"]]
    return {"sites": rows, "summary": "Problems found on this network" if bad else "This network passes post-quantum TLS cleanly"}


def to_text(res: dict) -> str:
    out = ["CUTOVER egress check: can post-quantum TLS get out of this network?", ""]
    for r in res["sites"]:
        b = r["probes"].get("browser", {})
        out.append(f"  {r['site']:<24} {r['verdict']}  (browser hello {b.get('hello_bytes')} B: {b.get('outcome')}, "
                   f"{b.get('group')}, {b.get('ms')} ms)")
        for n in r["notes"]:
            out.append(f"      - {n}")
    out += ["", "  " + res["summary"]]
    return "\n".join(out)
