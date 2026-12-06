"""Run the checks for every endpoint in scope, politely (bounded concurrency, sequential probes per
endpoint, short pauses), and return one JSON-ready result."""
from __future__ import annotations

import concurrent.futures as cf
import ipaddress
import math
import platform
import socket
import ssl
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone

from . import DEADLINE, __version__, assess, fetch, paths, rootstore, tlsprobe
from .certs import Cert
from .scope import Endpoint


class Options:
    def __init__(self, timeout: float = 6.0, workers: int = 8, aia: bool = True, fast: bool = False,
                 pause: float = 0.15, include_local: bool = True, ca_bundles=None, demo_public=None, lab: bool = False,
                 all_ips: bool = False):
        self.timeout = max(1.0, min(float(timeout), 30.0))
        self.workers = max(1, min(int(workers), 64))
        self.aia, self.fast, self.pause = aia, fast, max(0.0, pause)
        self.include_local, self.ca_bundles, self.demo_public = include_local, ca_bundles or [], demo_public or []
        self.lab = lab
        self.all_ips = all_ips

    def as_dict(self):
        return {"timeout": self.timeout, "workers": self.workers, "aia": self.aia, "fast": self.fast,
                "local_trust_store": self.include_local, "ca_bundles": [str(b) for b in self.ca_bundles],
                "all_ips": self.all_ips}


def _no_tls_reason(*probes) -> str:
    r = probes[0]
    if r.outcome == "alert":
        return f"the server refused every TLS hello (alert: {r.alert})"
    if r.outcome == "garbage":
        return r.error or "reply is not TLS"
    return {"timeout": "connected, but no TLS reply (wrong port, needs STARTTLS, or a slow/filtered service)",
            "closed": "connected, but the server hung up without a TLS reply",
            "reset": "connected, but the connection was reset (filtered, or not a TLS port)"}.get(
        r.outcome, r.error or "doesn't answer TLS here")


def _is_global(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_global
    except ValueError:
        return False


def _resolve(host: str) -> tuple[list[str], str | None]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ips = list(dict.fromkeys(i[4][0] for i in infos))
        return ips, None
    except socket.gaierror as exc:
        return [], f"name does not resolve ({exc.strerror or exc})"


def check_endpoint(ep: Endpoint, store: rootstore.RootStore, aia: fetch.AIAFetcher, opt: Options) -> dict:
    t0 = time.monotonic()
    res: dict = {"target": ep.label, "host": ep.host, "port": ep.port, "sni": ep.sni, "starttls": ep.starttls,
                 "ips": [], "reachable": False, "error": None, "probes": {}, "chain": [], "paths": [],
                 "findings": [], "tls": {}}
    ips, err = _resolve(ep.host)
    res["ips"] = ips[:6]
    if err:
        res["error"] = err
        return _finish(res, t0)
    probes: dict[str, tlsprobe.ProbeResult] = {}

    def run(name, **kw):
        spec = dict(tlsprobe.PROBES.get(name, tlsprobe.PROBES["classic"]))
        spec.update(kw)
        r = tlsprobe.probe(ep.host, ep.port, ep.sni, name, starttls=ep.starttls, timeout=opt.timeout, **spec)
        probes[name] = r
        time.sleep(opt.pause)
        return r

    classic = run("classic", want_certs=True)
    if classic.outcome in ("refused",) or (classic.outcome == "timeout" and classic.error == "connect timed out"):
        res["error"] = "connection refused" if classic.outcome == "refused" else "no answer (filtered or offline)"
        res["probes"] = {k: v.as_dict() for k, v in probes.items()}
        return _finish(res, t0)
    if classic.outcome == "garbage":
        res["error"] = classic.error
    browser = run("browser")
    if browser.outcome not in ("server_hello", "hrr") and classic.outcome in ("server_hello", "hrr"):
        run("padded", pad_to=browser.hello_bytes)
    tls13 = classic.version == "TLS 1.3" or browser.version == "TLS 1.3"
    if tls13:
        pq = run("pq_only")
        if not opt.fast:
            if not (pq.outcome in ("server_hello", "hrr") and pq.group_id == 0x11EC):
                run("kyber_draft")
            run("cnsa")
    res["probes"] = {k: v.as_dict() for k, v in probes.items()}
    res["tls"] = {"best_version": classic.version or browser.version,
                  "classic_group": classic.group, "browser_group": browser.group}

    tls_seen = any(p.outcome in ("server_hello", "hrr") for p in (classic, browser))
    # nothing TLS-shaped came back: one quick OpenSSL attempt (it offers more than our hellos), not the full ladder
    ders, info = fetch.presented_chain(ep.host, ep.port, ep.sni, ep.starttls, opt.timeout, classic, quick=not tls_seen)
    res["tls"]["chain_via"] = info.get("via")
    if info.get("cipher"):
        res["tls"]["cipher"] = info["cipher"]
    if not ders and not tls_seen:
        res["error"] = res["error"] or _no_tls_reason(classic, browser)
        return _finish(res, t0)
    res["reachable"] = True
    presented: list[Cert] = []
    for d in ders:
        try:
            presented.append(Cert.from_der(d, "presented"))
        except Exception:  # noqa: BLE001
            continue
    cps = paths.build(presented[0], presented[1:], store, aia) if presented else []
    public = any(_is_global(ip) for ip in ips)
    cf_, cfacts = assess.chain_findings(ep.sni, presented, cps, public_address=public)
    pf, pfacts = assess.pq_findings(probes)
    findings = sorted(cf_ + pf, key=lambda f: assess.SEV_ORDER[f["severity"]])
    res["findings"] = findings
    res["facts"] = {**cfacts, **pfacts}
    res["chain"] = [c.describe("leaf" if i == 0 else ("root" if c.self_issued else
                                                      ("intermediate" if c.is_ca else "extra")))
                    for i, c in enumerate(presented)]
    res["paths"] = [{"store": p.store, "anchor": p.anchor.cert.describe()["cn"] if p.anchor else None,
                     "used_aia": p.used_aia, "notes": p.notes, "p256_cas": len(p.p256_cas),
                     "certs": [dict(c.describe("leaf" if i == 0 else ("root" if (p.anchor and i == len(p.certs) - 1) else "intermediate")),
                                    source=c.source) for i, c in enumerate(p.certs)]}
                    for p in cps[:4]]
    return _finish(res, t0)


def _finish(res: dict, t0: float) -> dict:
    res["grade"] = assess.grade(res["findings"], res["reachable"])
    res["headline"] = assess.headline(res["findings"], res["reachable"], res["error"])
    sev = [f["severity"] for f in res["findings"] if f["severity"] not in ("good", "info")]
    res["worst"] = min(sev, key=lambda s: assess.SEV_ORDER[s]) if sev else ("good" if res["reachable"] else "error")
    res["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
    return res


def run(endpoints: list[Endpoint], opt: Options | None = None, progress=None, cancel: threading.Event | None = None,
        scope_notes: list[str] | None = None, title: str = "") -> dict:
    opt = opt or Options()
    started = datetime.now(timezone.utc)
    scope_notes = list(scope_notes or [])
    if opt.all_ips:
        endpoints, note = expand_all_ips(endpoints)
        if note:
            scope_notes.append(note)
    store = rootstore.load(opt.include_local, opt.ca_bundles, opt.demo_public)
    aia = fetch.AIAFetcher(enabled=opt.aia, timeout=min(opt.timeout, 8), allow_loopback=opt.lab)
    results: list[dict | None] = [None] * len(endpoints)
    done = 0
    lock = threading.Lock()
    with cf.ThreadPoolExecutor(max_workers=opt.workers) as pool:
        futs = {}
        for i, ep in enumerate(endpoints):
            futs[pool.submit(_guarded, check_endpoint, ep, store, aia, opt, cancel)] = i
        for fut in cf.as_completed(futs):
            i = futs[fut]
            results[i] = fut.result()
            with lock:
                done += 1
            if progress:
                progress(done, len(endpoints), results[i])
    eps = [r for r in results if r is not None]
    for n, r in enumerate(eps, 1):
        r["id"] = f"E{n:03d}"
    return build_report(eps, opt, store, aia, started, scope_notes, title)


def expand_all_ips(endpoints: list[Endpoint], cap: int = 4096) -> tuple[list[Endpoint], str]:
    """One endpoint per address a name resolves to (same SNI), so one stale node behind DNS or a
    load-balancer pool can't hide behind its healthy siblings."""
    out: list[Endpoint] = []
    added = 0
    for ep in endpoints:
        try:
            ipaddress.ip_address(ep.host)
            out.append(ep)
            continue
        except ValueError:
            pass
        ips, _err = _resolve(ep.host)
        if len(ips) <= 1:
            out.append(ep)
            continue
        for ip in ips[:16]:
            if len(out) >= cap:
                break
            out.append(Endpoint(host=ip, port=ep.port, sni=ep.sni, starttls=ep.starttls,
                                label=f"{ep.label} @ {ip}"))
            added += 1
        added -= 1
    note = f"--all-ips added {added} endpoint(s) for names with several addresses" if added > 0 else ""
    return out, note


def _guarded(fn, ep, store, aia, opt, cancel):
    if cancel is not None and cancel.is_set():
        return {"target": ep.label, "host": ep.host, "port": ep.port, "sni": ep.sni, "starttls": ep.starttls,
                "ips": [], "reachable": False, "error": "skipped (scan cancelled)", "probes": {}, "chain": [],
                "paths": [], "findings": [], "tls": {}, "grade": "?", "headline": "Skipped", "worst": "error",
                "elapsed_ms": 0}
    try:
        return fn(ep, store, aia, opt)
    except Exception as exc:  # noqa: BLE001 - one odd endpoint must never sink the scan
        return {"target": ep.label, "host": ep.host, "port": ep.port, "sni": ep.sni, "starttls": ep.starttls,
                "ips": [], "reachable": False, "error": f"internal error: {type(exc).__name__}: {str(exc)[:200]}",
                "probes": {}, "chain": [], "paths": [], "findings": [], "tls": {}, "grade": "?",
                "headline": "Error", "worst": "error", "elapsed_ms": 0}


def build_report(eps: list[dict], opt: Options, store: rootstore.RootStore, aia: fetch.AIAFetcher,
                 started: datetime, scope_notes: list[str], title: str) -> dict:
    from . import plan
    reach = [e for e in eps if e["reachable"]]
    codes = Counter(f["code"] for e in eps for f in e["findings"])
    grades = Counter(e["grade"] for e in eps)
    facts = [e.get("facts", {}) for e in reach]
    tls_ok = [f for f in facts if f.get("pq") not in (None, "unknown")]
    summary = {
        "endpoints": len(eps), "reachable": len(reach), "unreachable": len(eps) - len(reach),
        "grades": {g: grades.get(g, 0) for g in "ABCDF?"},
        "breaks": codes.get("DL-BREAK", 0), "renewal_trap": codes.get("DL-RENEW", 0),
        "served_p256": codes.get("DL-SERVED", 0), "private_p256": codes.get("DL-PRIVATE", 0),
        "untrusted": codes.get("CHAIN-UNTRUSTED", 0), "expired": codes.get("CERT-EXPIRED", 0),
        "intercepted": codes.get("CHAIN-INTERCEPTED", 0),
        "pq_yes": sum(1 for f in tls_ok if f.get("pq") == "yes"),
        "pq_supported": sum(1 for f in tls_ok if f.get("pq") == "supported-not-preferred"),
        "pq_no": sum(1 for f in tls_ok if f.get("pq") == "no"),
        "pq_path_broken": sum(1 for f in tls_ok if f.get("pq") in ("path-broken", "rejected")),
        "no_tls13": sum(1 for f in tls_ok if f.get("pq") == "no-tls13"),
        "cnsa": sum(1 for f in facts if f.get("cnsa")),
    }
    at_risk = summary["breaks"] + summary["renewal_trap"] + summary["expired"]
    summary["deadline_ready_pct"] = round(100 * (len(reach) - at_risk) / len(reach)) if reach else 0
    summary["pq_ready_pct"] = round(100 * summary["pq_yes"] / len(tls_ok)) if tls_ok else 0
    # who issued the certificates that need to change: the list of people to call
    owners: dict[str, dict] = defaultdict(lambda: {"endpoints": [], "p256_cas": set(), "codes": Counter()})
    for e in eps:
        for f in e["findings"]:
            if f["code"] in ("DL-BREAK", "DL-RENEW", "DL-SERVED", "DL-PRIVATE"):
                path = (e.get("paths") or [{}])[0]
                cas = [c for c in path.get("certs", [])[1:] if c["p256"]] or [c for c in e["chain"][1:] if c["p256"]]
                org = (cas[0]["org"] or cas[0]["cn"]) if cas else (e["chain"][0]["issuer_org"] if e["chain"] else "Unknown")
                o = owners[org or "Unknown"]
                o["endpoints"].append(e["target"])
                o["codes"][f["code"]] += 1
                for c in cas:
                    o["p256_cas"].add(f"{c['cn']} ({c['key']['label']})")
    ca_owners = sorted(({"owner": k, "endpoints": v["endpoints"], "p256_cas": sorted(v["p256_cas"]),
                         "codes": dict(v["codes"])} for k, v in owners.items()), key=lambda x: -len(x["endpoints"]))
    days_left = math.ceil((DEADLINE - datetime.now(timezone.utc)).total_seconds() / 86400)
    meta = {
        "tool": "CUTOVER", "version": __version__, "title": title or "CUTOVER scan",
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "started": started.isoformat(timespec="seconds"), "deadline": DEADLINE.isoformat(),
        "days_left": days_left, "options": opt.as_dict(), "scope_notes": scope_notes,
        "root_store": {**store.meta, "p256_roots": store.p256_roots("chrome"), "local_roots": store.counts.get("local", 0),
                       "extra_roots": store.counts.get("extra", 0)},
        "aia_fetches": aia.log[:200], "python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION,
        "host_os": platform.system(), "classification": "TLP:AMBER", "redacted": False,
    }
    report = {"meta": meta, "summary": summary, "endpoints": eps, "ca_owners": ca_owners,
              "certificates": group_certificates(eps)}
    summary["certificates"] = len(report["certificates"])
    summary["certificates_to_replace"] = sum(1 for c in report["certificates"] if c["status"] in ("breaks", "renewal"))
    report["plan"] = plan.build(report)
    report["vendor_asks"] = plan.vendor_asks(report)
    report["refs"] = assess.REFS
    return report


DEADLINE_RANK = {"breaks": 0, "renewal": 1, "private-p256": 2, "untrusted": 3, "private-clean": 4, "clean": 5, "unknown": 6}


def group_certificates(eps: list[dict]) -> list[dict]:
    """Work comes in certificates, not endpoints: one wildcard can sit on forty hosts."""
    groups: dict[str, dict] = {}
    for e in eps:
        if not e.get("reachable") or not e.get("chain"):
            continue
        leaf = e["chain"][0]
        path = (e.get("paths") or [{}])[0].get("certs") or e["chain"]
        iss = path[1] if len(path) > 1 else {}
        g = groups.setdefault(leaf["sha256"], {
            "sha256": leaf["sha256"], "cn": leaf["cn"], "sans": leaf.get("sans", [])[:8], "san_count": leaf.get("san_count", 0),
            "key": leaf["key"]["label"], "not_after": leaf["not_after"], "issuer": iss.get("cn", leaf.get("issuer_cn", "")),
            "issuer_org": iss.get("org", leaf.get("issuer_org", "")), "issuer_key": (iss.get("key") or {}).get("label", ""),
            "p256_cas": sorted({c["cn"] for c in path[1:] if c.get("p256")}), "status": "unknown", "endpoints": []})
        g["endpoints"].append(e["target"])
        st = (e.get("facts") or {}).get("deadline", "unknown")
        if DEADLINE_RANK.get(st, 9) < DEADLINE_RANK.get(g["status"], 9):
            g["status"] = st
    return sorted(groups.values(), key=lambda g: (DEADLINE_RANK.get(g["status"], 9), g["not_after"]))


EMPTY_SUMMARY = {"certificates": 0, "certificates_to_replace": 0, "intercepted": 0, "endpoints": 0, "reachable": 0, "unreachable": 0, "grades": {g: 0 for g in "ABCDF?"}, "breaks": 0,
                 "renewal_trap": 0, "served_p256": 0, "private_p256": 0, "untrusted": 0, "expired": 0, "pq_yes": 0,
                 "pq_supported": 0, "pq_no": 0, "pq_path_broken": 0, "no_tls13": 0, "cnsa": 0,
                 "deadline_ready_pct": 0, "pq_ready_pct": 0}


def wrap(kind: str, payload: dict, title: str) -> dict:
    """Package an inventory / egress / discovery result so the same report and exports can show it."""
    store_meta = payload.get("root_store") or rootstore.load(include_local=False).meta
    meta = {"tool": "CUTOVER", "version": __version__, "title": title,
            "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"), "deadline": DEADLINE.isoformat(),
            "days_left": math.ceil((DEADLINE - datetime.now(timezone.utc)).total_seconds() / 86400), "options": {"timeout": None, "workers": None,
            "aia": False, "fast": False, "local_trust_store": True, "ca_bundles": []}, "scope_notes": [],
            "root_store": {**store_meta, "p256_roots": [], "local_roots": payload.get("local_roots", 0), "extra_roots": 0},
            "aia_fetches": [], "python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION,
            "host_os": platform.system(), "classification": "TLP:AMBER", "redacted": False}
    return {"kind": kind, "meta": meta, "summary": dict(EMPTY_SUMMARY), "endpoints": [], "ca_owners": [], "plan": [],
            "certificates": [],
            "vendor_asks": [], "refs": assess.REFS, kind: payload}
