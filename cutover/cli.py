"""cutover - command line."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import webbrowser
from pathlib import Path

from . import DEADLINE, __version__

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
GRADE_COL = {"A": "32", "B": "92", "C": "33", "D": "93", "F": "31", "?": "90"}


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def _write_outputs(data: dict, outdir: Path, formats: list[str], share: bool) -> list[Path]:
    from . import exports, redact
    outdir.mkdir(parents=True, exist_ok=True)
    written = []

    def write(d: dict) -> None:
        allowed = exports.formats_for(d)
        for f in formats:
            if f not in allowed:
                continue
            body, name, _mime = exports.render(d, f)
            p = outdir / name
            p.write_bytes(body)
            written.append(p)
    # the full reports go first, so a problem with the share-safe copy can never cost you the scan
    write(data)
    if share and data.get("kind", "scan") == "scan":
        try:
            write(redact.share_safe(data))
        except Exception as exc:  # noqa: BLE001
            print(f"  Could not write the share-safe copy ({type(exc).__name__}: {exc}). "
                  "The full reports are saved; run `cutover report <json> --share-only` to retry.")
    return written


def _formats(arg: str) -> list[str]:
    from . import exports
    if arg == "all":
        return list(exports.ORDER)
    if not arg:
        return []
    out = [f.strip().lower() for f in arg.split(",") if f.strip()]
    bad = [f for f in out if f not in exports.FORMATS]
    if bad:
        raise SystemExit(f"Unknown format(s): {', '.join(bad)}. Choose from: {', '.join(exports.ORDER)}")
    return out


def _print_summary(data: dict) -> None:
    s, m = data["summary"], data["meta"]
    print()
    for e in data["endpoints"]:
        g = e["grade"]
        print(f"  {c(g, GRADE_COL.get(g, '0'))}  {e['target']:<44} {e['headline']}")
    print()
    print(f"  {c(str(s['breaks']), '31')} break on 15 Mar 2027   {c(str(s['renewal_trap']), '33')} renewal trap   "
          f"{s['served_p256'] + s['private_p256']} P-256 served/internal   {s['pq_ready_pct']}% post-quantum   "
          f"{s['pq_path_broken']} PQ path broken   {s['no_tls13']} no TLS 1.3   {s['unreachable']} unreachable")
    if s.get("intercepted"):
        print(c(f"  {s['intercepted']} endpoint(s) answered through TLS interception: results describe the inspection "
                "device, not the real server.", "33"))
    print(f"  {m['days_left']} days to 15 March 2027 (00:00 UTC).")


def cmd_scan(a) -> int:
    from . import scan, scope
    text = ""
    for f in a.file or []:
        text += Path(f).read_text(encoding="utf-8", errors="replace") + "\n"
    text += "\n".join(a.targets or [])
    if not text.strip():
        print("Nothing to scan. Give targets (cutover scan example.com) or a scope file (-f scope.txt).")
        return 1
    try:
        ports = [int(p) for p in a.ports.split(",") if p.strip()]
        eps, notes = scope.parse(text, ports=ports, max_endpoints=a.max_endpoints)
    except (ValueError, scope.ScopeError) as exc:
        print(f"Scope problem: {exc}")
        return 1
    if not eps:
        print("No targets found in the scope.")
        return 1
    print(f"CUTOVER {__version__}: {len(eps)} endpoint(s) in scope." + (f" ({'; '.join(notes)})" if notes else ""))
    if len(eps) > 50 and not a.yes:
        if not sys.stdin.isatty():
            print("More than 50 endpoints: re-run with --yes to confirm you're authorised to test them all.")
            return 1
        ans = input(f"Check {len(eps)} endpoints? Only scan systems you own or may test. [y/N] ").strip().lower()
        if ans not in ("y", "yes"):
            return 1
    opt = scan.Options(timeout=a.timeout, workers=a.workers, aia=not a.no_aia, fast=a.fast,
                       include_local=not a.no_local_roots, ca_bundles=[Path(b) for b in a.ca_bundle or []],
                       all_ips=a.all_ips)
    t0 = time.time()

    def progress(done, total, res):
        if a.quiet:
            return
        if sys.stdout.isatty():
            sys.stdout.write(f"\r  [{done}/{total}] {res.get('target', '')[:46]:<46} {res.get('headline', '')[:38]:<38}")
            sys.stdout.flush()
    data = scan.run(eps, opt, progress=progress, scope_notes=notes, title=a.title or f"Scan of {len(eps)} endpoint(s)")
    if not a.quiet:
        if sys.stdout.isatty():
            sys.stdout.write("\r" + " " * 92 + "\r")
        _print_summary(data)
        print(f"  Done in {time.time() - t0:.1f} s.")
    return _finish(data, a)


def _finish(data: dict, a) -> int:
    outdir = Path(a.output)
    written = _write_outputs(data, outdir, _formats(a.formats), a.share_safe)
    if written and not getattr(a, "quiet", False):
        print("\n  Reports:")
        for p in written:
            print(f"    {p}")
        html = [p for p in written if p.suffix == ".html" and "share-safe" not in p.name]
        if html and getattr(a, "open", False):
            webbrowser.open(html[0].resolve().as_uri())
    if getattr(a, "fail_on", None):
        limit = SEV_RANK[a.fail_on]
        worst = [f for e in data["endpoints"] for f in e["findings"] if SEV_RANK.get(f["severity"], 9) <= limit]
        if worst:
            print(f"\n  {len(worst)} finding(s) at or above '{a.fail_on}' (exit code 2).")
            return 2
    return 0


def cmd_demo(a) -> int:
    from . import lab, scan, scope
    print("Starting the built-in lab: eleven small TLS servers on 127.0.0.1, each showing one real situation…")
    with lab.Lab() as L:
        eps, notes = scope.parse(L.scope_text)
        opt = scan.Options(timeout=4, demo_public=L.public_roots, ca_bundles=[L.private_bundle], lab=True, pause=0.02,
                           include_local=False)
        data = scan.run(eps, opt, scope_notes=notes, title=L.title)
    _print_summary(data)
    if not L.pq_capable:
        print("  Note: this Python's OpenSSL is older than 3.5, so the lab's own servers can't offer post-quantum.\n"
              "  Scanning real servers isn't affected: CUTOVER builds its post-quantum hellos itself.")
    a.formats = a.formats or "html,pdf,xlsx,cbom,md"
    a.fail_on = None
    a.share_safe = True
    return _finish(data, a)


def cmd_chain(a) -> int:
    from . import assess, paths, rootstore
    from .certs import load_many
    blob = Path(a.file).read_bytes()
    certs = load_many(blob, "file")
    if not certs:
        print("No certificates found in that file (PEM, DER or PKCS#7). Private keys are ignored.")
        return 1
    store = rootstore.load(include_local=not a.no_local_roots, extra_bundles=[Path(b) for b in a.ca_bundle or []])
    leaf = next((x for x in certs if not x.is_ca), certs[0])
    others = [x for x in certs if x is not leaf]
    cps = paths.build(leaf, others, store, None)
    findings, facts = assess.chain_findings(a.host, [leaf] + others, cps)
    d = leaf.describe()
    print(f"\n  {d['cn']}  ({d['key']['label']}, valid {d['not_before'][:10]} to {d['not_after'][:10]})")
    if cps:
        p = cps[0]
        for i, x in enumerate(p.certs):
            dd = x.describe()
            flag = c("  <- P-256 CA key", "31") if (i > 0 and x.is_p256) else ""
            print(f"  {'   ' * i}└ {dd['cn']} [{dd['key']['label']}]{flag}")
        print(f"  ends at: {p.anchor.cert.describe()['cn'] if p.anchor else 'no trusted root'} ({p.store})")
    print()
    if not findings:
        print(c("  Clean: nothing in this chain is affected by the 15 March 2027 rule.", "32"))
    for f in findings:
        col = {"critical": "31", "high": "33", "medium": "33"}.get(f["severity"], "0")
        print(f"  {c(f['severity'].upper(), col)} {f['title']}\n      {f['detail']}" + (f"\n      Do: {f['fix']}" if f["fix"] else ""))
    if a.json:
        print(json.dumps({"facts": facts, "findings": findings}, indent=2))
    return 2 if any(f["code"] == "DL-BREAK" for f in findings) else 0


def cmd_discover(a) -> int:
    from . import discover
    try:
        rows = json.loads(Path(a.from_file).read_text()) if a.from_file else discover.fetch_crtsh(a.domain)
    except (ValueError, ConnectionError) as exc:
        print(exc)
        return 1
    s = discover.summarize(a.domain, rows)
    text = discover.scope_text(s)
    if a.output:
        Path(a.output).write_text(text, encoding="utf-8")
        print(f"{len(s['names'])} names written to {a.output}. Review it, then: cutover scan -f {a.output}")
    else:
        print(text)
    print("Top issuers: " + ", ".join(f"{n} ({k})" for n, k in s["issuers"][:6]))
    return 0


def cmd_inventory(a) -> int:
    from . import inventory, scan
    missing = [x for x in a.paths if not Path(x).expanduser().exists()]
    if missing:
        print("Not found: " + ", ".join(missing))
        return 1
    res = inventory.run(a.paths, include_trust_store=not a.no_trust_store, include_code=not a.no_code,
                        ca_bundles=[Path(b) for b in a.ca_bundle or []], max_files=a.max_files)
    c_ = res["counts"]
    print(f"\n  Looked at {c_['files_seen']} files: {c_['certificates']} certificates in {c_['cert_files']} files, "
          f"{c_['configs']} configs, {c_['keystores']} keystores (not opened), {c_['private_keys']} private keys (not read).\n")
    for f in res["findings"]:
        if f["severity"] in ("info",) and not a.verbose:
            continue
        col = {"critical": "31", "high": "33", "medium": "33", "good": "32"}.get(f["severity"], "0")
        where = f"{f['path']}:{f['line']}" if f.get("line") else f["path"]
        print(f"  {c(f['severity'].upper(), col):<8} {f['title']}\n           {where}\n           {f['detail'][:220]}")
    hidden = sum(1 for f in res["findings"] if f["severity"] == "info")
    if hidden and not a.verbose:
        print(f"\n  {hidden} informational item(s) hidden (code uses, non-Chrome roots…). Add -v, or see the report.")
    data = scan.wrap("inventory", res, "Inventory: " + (", ".join(a.paths) or "trust store"))
    a.share_safe = False
    a.fail_on = None
    return _finish(data, a)


def cmd_egress(a) -> int:
    from . import egress, scan
    res = egress.check(a.sites or None, timeout=a.timeout)
    print(egress.to_text(res))
    data = scan.wrap("egress", res, "Egress check from this network")
    a.share_safe, a.fail_on = False, None
    return _finish(data, a) if a.formats != "none" else 0


def cmd_diff(a) -> int:
    from . import diff
    old, new = json.loads(Path(a.old).read_text()), json.loads(Path(a.new).read_text())
    d = diff.compare(old, new)
    print(json.dumps(d, indent=2) if a.json else diff.to_text(d))
    return 2 if d["regressions"] else 0


def cmd_report(a) -> int:
    data = json.loads(Path(a.file).read_text())
    if a.share_only:
        from . import redact
        data = redact.share_safe(data)
    a.fail_on = None
    return _finish(data, a)


def cmd_roots(a) -> int:
    from . import rootstore
    rs = rootstore.load(include_local=False)
    print(f"Bundled Chrome Root Store: version {rs.meta['version_major']}, {rs.meta['roots']} roots (fetched {rs.meta['fetched']}).")
    print("Roots with ECDSA P-256 keys (anything chaining to these breaks in Chrome/Edge from 15 March 2027):")
    for r in rs.p256_roots("chrome"):
        print(f"  - {r['cn']}  sha256:{r['sha256'][:16]}…")
    print("Most affected chains break because of a P-256 *intermediate*, not a root: run 'cutover scan' or 'cutover chain'.")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="cutover", description=(
        f"CUTOVER {__version__}: find what breaks when Chrome and Edge stop trusting P-256 CA keys on "
        f"{DEADLINE:%d %B %Y}, and how ready your TLS is for post-quantum key exchange."))
    p.add_argument("--version", action="version", version=f"cutover {__version__}")
    sub = p.add_subparsers(dest="cmd")

    def outputs(sp, default="html,json"):
        sp.add_argument("-o", "--output", default="cutover-reports", help="folder for reports (default: cutover-reports)")
        sp.add_argument("--formats", default=default, help="comma list or 'all': html,pdf,docx,xlsx,cbom,md,letters,csv,json")
        sp.add_argument("--open", action="store_true", help="open the HTML report when done")

    s = sub.add_parser("scan", help="check endpoints you own (hostnames, host:port, URLs, IPs, ranges)")
    s.add_argument("targets", nargs="*")
    s.add_argument("-f", "--file", action="append", help="scope file, one target per line (repeatable)")
    s.add_argument("--ports", default="443", help="ports for bare hostnames/IPs (default 443)")
    s.add_argument("--timeout", type=float, default=6.0)
    s.add_argument("--workers", type=int, default=8, help="endpoints checked in parallel (default 8, max 64)")
    s.add_argument("--no-aia", action="store_true", help="don't download missing intermediates from CAs")
    s.add_argument("--no-local-roots", action="store_true", help="ignore this computer's trusted roots")
    s.add_argument("--ca-bundle", action="append", help="PEM with your internal root CA(s) (repeatable)")
    s.add_argument("--fast", action="store_true", help="skip ML-KEM-1024 and obsolete Kyber tests")
    s.add_argument("--all-ips", action="store_true", help="check every address each name resolves to (LB/DNS pools)")
    s.add_argument("--max-endpoints", type=int, default=1024)
    s.add_argument("--title", default="")
    s.add_argument("--share-safe", action="store_true", help="also write share-safe copies (aliases, TLP:GREEN)")
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit 2 if findings at/above this")
    s.add_argument("-y", "--yes", action="store_true", help="don't ask before scanning more than 50 endpoints")
    s.add_argument("-q", "--quiet", action="store_true")
    outputs(s)
    s.set_defaults(fn=cmd_scan)

    d = sub.add_parser("demo", help="scan a built-in lab on 127.0.0.1 and write example reports")
    outputs(d, default="")
    d.set_defaults(fn=cmd_demo, quiet=False)

    ch = sub.add_parser("chain", help="offline: check a certificate/chain file against the 15 March rule")
    ch.add_argument("file")
    ch.add_argument("--host", help="hostname to check the certificate name against")
    ch.add_argument("--ca-bundle", action="append")
    ch.add_argument("--no-local-roots", action="store_true")
    ch.add_argument("--json", action="store_true")
    ch.set_defaults(fn=cmd_chain)

    di = sub.add_parser("discover", help="list your hostnames from Certificate Transparency (crt.sh)")
    di.add_argument("domain")
    di.add_argument("-o", "--output", help="write a scope file to review")
    di.add_argument("--from-file", help="use a saved crt.sh JSON file instead of asking crt.sh")
    di.set_defaults(fn=cmd_discover)

    iv = sub.add_parser("inventory", help="offline: trust store, certificate files, configs, SSH, code")
    iv.add_argument("paths", nargs="*")
    iv.add_argument("--no-trust-store", action="store_true")
    iv.add_argument("--no-code", action="store_true")
    iv.add_argument("--ca-bundle", action="append")
    iv.add_argument("-v", "--verbose", action="store_true")
    iv.add_argument("--max-files", type=int, default=50000)
    outputs(iv)
    iv.set_defaults(fn=cmd_inventory)

    eg = sub.add_parser("egress", help="does post-quantum TLS get out of this network? is TLS intercepted?")
    eg.add_argument("sites", nargs="*")
    eg.add_argument("--timeout", type=float, default=8.0)
    outputs(eg, default="none")
    eg.set_defaults(fn=cmd_egress)

    df = sub.add_parser("diff", help="compare two scan JSON files (exit 2 on regressions)")
    df.add_argument("old")
    df.add_argument("new")
    df.add_argument("--json", action="store_true")
    df.set_defaults(fn=cmd_diff)

    rp = sub.add_parser("report", help="re-render a scan JSON into other formats")
    rp.add_argument("file")
    rp.add_argument("--share-safe", action="store_true", help="also write share-safe copies")
    rp.add_argument("--share-only", action="store_true", help="only write share-safe copies")
    outputs(rp, default="all")
    rp.set_defaults(fn=cmd_report)

    ro = sub.add_parser("roots", help="show the bundled Chrome Root Store and its P-256 roots")
    ro.set_defaults(fn=cmd_roots)

    sv = sub.add_parser("serve", help="open the local web UI (this computer only)")
    sv.add_argument("--port", type=int, default=8770)
    sv.add_argument("--no-browser", action="store_true")
    sv.set_defaults(fn=lambda a: __import__("cutover.web", fromlist=["serve"]).serve(a.port, not a.no_browser))

    argv = list(sys.argv[1:] if argv is None else argv)
    commands = set(sub.choices)
    if argv and argv[0] not in commands and not argv[0].startswith("-"):
        argv = ["scan"] + argv  # 'cutover example.com' == 'cutover scan example.com'
    a = p.parse_args(argv)
    if not getattr(a, "fn", None):
        p.print_help()
        print("\nQuick start:  cutover demo      (safe, offline)\n              cutover serve     (web UI)\n"
              "              cutover scan example.com --open")
        return 0
    if getattr(a, "formats", None) == "none":
        a.formats = ""
    try:
        return a.fn(a)
    except KeyboardInterrupt:
        print("\nStopped.")
        return 130
    except FileNotFoundError as exc:
        print(f"File not found: {exc.filename}")
        return 1
