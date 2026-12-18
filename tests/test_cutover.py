"""CUTOVER test suite. Everything runs offline against the built-in lab on 127.0.0.1."""
from __future__ import annotations

import json
import ssl
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cutover import DEADLINE, assess, cbom, diff, discover, exports, fetch, inventory, lab, redact, rootstore, scan, scope, tlsprobe
from cutover.certs import Cert, hostname_matches, load_many

FIX = Path(__file__).parent / "fixtures"
HAS_PQ_SERVER = ssl.OPENSSL_VERSION_INFO >= (3, 5)


# ------------------------------------------------------------------ lab scan (shared)
@pytest.fixture(scope="module")
def lab_report():
    with lab.Lab() as L:
        eps, notes = scope.parse(L.scope_text)
        opt = scan.Options(timeout=4, demo_public=L.public_roots, ca_bundles=[L.private_bundle], lab=True, pause=0,
                           include_local=False)
        rep = scan.run(eps, opt, scope_notes=notes, title="test lab")
    by = {e["sni"].split(".")[0]: e for e in rep["endpoints"]}
    return rep, by


def codes(e):
    return {f["code"] for f in e["findings"]}


def test_lab_every_endpoint_answers(lab_report):
    rep, by = lab_report
    assert rep["summary"]["endpoints"] == 11
    assert rep["summary"]["reachable"] == 11, [e.get("error") for e in rep["endpoints"]]


def test_p256_intermediate_valid_past_deadline_breaks(lab_report):
    _, by = lab_report
    e = by["shop"]
    assert "DL-BREAK" in codes(e)
    assert e["grade"] == "F"
    assert e["facts"]["deadline"] == "breaks"


def test_renewal_trap(lab_report):
    _, by = lab_report
    assert "DL-RENEW" in codes(by["billing"])
    assert by["billing"]["grade"] == "D"


def test_clean_chain(lab_report):
    _, by = lab_report
    assert by["www"]["facts"]["deadline"] == "clean"
    assert not codes(by["www"]) & {"DL-BREAK", "DL-RENEW", "DL-SERVED"}


def test_stray_p256_cross_certificate(lab_report):
    _, by = lab_report
    e = by["portal"]
    assert "DL-SERVED" in codes(e) and "DL-BREAK" not in codes(e)
    assert len(e["paths"]) >= 2  # a clean path and a P-256 path


def test_internal_p256(lab_report):
    _, by = lab_report
    assert "DL-PRIVATE" in codes(by["intranet"])
    assert by["intranet"]["facts"]["anchor_store"] == "extra"


def test_incomplete_chain_completed_via_aia(lab_report):
    _, by = lab_report
    e = by["status"]
    assert "CHAIN-INCOMPLETE" in codes(e)
    assert e["paths"][0]["used_aia"] is True
    assert e["facts"]["deadline"] == "clean"


def test_expired(lab_report):
    _, by = lab_report
    assert "CERT-EXPIRED" in codes(by["vpn"])
    assert by["vpn"]["grade"] == "F"


def test_tls12_only(lab_report):
    _, by = lab_report
    assert "PQ-NOTLS13" in codes(by["legacy"])
    assert by["legacy"]["tls"]["best_version"] == "TLS 1.2"


def test_middlebox_that_drops_big_hellos(lab_report):
    _, by = lab_report
    e = by["api"]
    assert "PQ-PATH" in codes(e)
    assert e["probes"]["classic"]["outcome"] == "server_hello"
    assert e["probes"]["browser"]["outcome"] in ("reset", "closed", "timeout")
    assert e["probes"]["padded"]["outcome"] in ("reset", "closed", "timeout")  # -> diagnosed as a size problem
    assert "size" in next(f for f in e["findings"] if f["code"] == "PQ-PATH")["detail"]
    assert e["chain"], "chain must still be read through the middlebox (small hello)"


def test_starttls_smtp(lab_report):
    _, by = lab_report
    e = by["mail"]
    assert e["starttls"] == "smtp" and e["reachable"]
    assert e["facts"]["deadline"] == "clean"


@pytest.mark.skipif(not HAS_PQ_SERVER, reason="lab servers need OpenSSL 3.5+ for X25519MLKEM768")
def test_post_quantum_detected(lab_report):
    _, by = lab_report
    assert by["www"]["facts"]["pq"] == "yes"
    assert "PQ-OK" in codes(by["www"])
    assert by["billing"]["facts"]["pq"] == "no"  # server pinned to X25519
    assert by["www"]["grade"] == "A"


def test_plan_and_vendor_asks(lab_report):
    rep, _ = lab_report
    phases = [p["phase"] for p in rep["plan"]]
    assert len(phases) == 4
    assert any("Lab Trust Services" in a["to"] for a in rep["vendor_asks"])
    assert any("appliance" in a["to"] for a in rep["vendor_asks"])  # PQ-PATH -> network vendor letter
    assert rep["ca_owners"][0]["owner"] == "Lab Trust Services"


# ------------------------------------------------------------------ exports
@pytest.mark.parametrize("fmt", exports.ORDER)
def test_every_export_renders(lab_report, fmt):
    rep, _ = lab_report
    body, name, mime = exports.render(rep, fmt)
    assert len(body) > 500 and name.endswith(exports.FORMATS[fmt][2])
    if fmt == "pdf":
        assert body[:4] == b"%PDF"
    if fmt in ("xlsx", "docx"):
        assert body[:2] == b"PK"


def test_html_report_is_locked_down(lab_report):
    rep, _ = lab_report
    html, csp = exports.render_html(rep)
    assert "default-src 'none'" in csp and "unsafe-inline" not in csp
    # data is inert JSON: no raw '<' inside the data block
    block = html.split('id="cutover-data">', 1)[1].split("</script>", 1)[0]
    assert "<" not in block


def test_cbom_valid_cyclonedx_1_6(lab_report):
    rep, _ = lab_report
    bom = cbom.build(rep)
    assert bom["specVersion"] == "1.6"
    kinds = {c["cryptoProperties"]["assetType"] for c in bom["components"]}
    assert {"algorithm", "certificate", "protocol", "related-crypto-material"} <= kinds
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
    except ImportError:
        pytest.skip("cyclonedx-python-lib not installed")
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom)) is None


def test_csv_formula_injection_guard():
    assert exports.cell("=HYPERLINK(\"x\")").startswith("'")
    assert exports.cell("@SUM(1)").startswith("'")
    assert exports.cell("normal") == "normal"


def test_share_safe_leaks_nothing(lab_report):
    rep, _ = lab_report
    s = redact.share_safe(rep)
    blob = json.dumps(s)
    for leak in ("lab.test", "corp.test", "127.0.0.1", "Corp Internal Root", "Corp Issuing CA"):
        assert leak not in blob, leak
    assert "Lab ECC DV CA E7" in blob  # public CA names stay: they're what you ask your CA about
    assert s["meta"]["classification"] == "TLP:GREEN"
    for fmt in exports.ORDER:
        body, _, _ = exports.render(s, fmt)
        if fmt in ("html", "md", "csv", "json", "letters", "cbom"):
            assert b"lab.test" not in body and b"127.0.0.1" not in body, fmt


def test_redact_ip_boundaries():
    rep = {"meta": {"options": {"ca_bundles": []}, "aia_fetches": [], "scope_notes": []}, "endpoints": [
        {"host": "10.0.0.1", "sni": None, "ips": ["10.0.0.1"], "target": "10.0.0.1:443", "chain": [], "paths": [],
         "facts": {"anchor_store": "chrome"}, "note": "10.0.0.10 and 110.0.0.1 and 10.0.0.1:8443"}]}
    out = json.dumps(redact.share_safe(rep))
    assert "10.0.0.10" in out and "110.0.0.1" in out  # different addresses untouched
    assert "ip-01:8443" in out


# ------------------------------------------------------------------ diff
def test_diff_finds_regression(lab_report):
    rep, _ = lab_report
    old = json.loads(json.dumps(rep))
    new = json.loads(json.dumps(rep))
    for e in old["endpoints"]:  # pretend shop was clean last time
        if e["sni"].startswith("shop"):
            e["findings"] = [f for f in e["findings"] if f["code"] != "DL-BREAK"]
            e["grade"] = "A"
    d = diff.compare(old, new)
    assert any(r["target"].endswith("(shop.lab.test)") for r in d["regressions"])
    assert "DL-BREAK" in diff.to_text(d)


# ------------------------------------------------------------------ scope
def test_scope_parsing():
    eps, notes = scope.parse("""
        # comment
        example.com
        https://shop.example.com/cart
        portal.example.com:8443
        10.0.0.5:443 name=intranet.corp.local
        mail.example.com:25
        ldap.corp.local:389/ldap
        host.example.com:3389/tls
        [2001:db8::10]:443
        10.1.0.0/30
    """, ports=[443])
    keys = {(e.host, e.port, e.sni, e.starttls) for e in eps}
    assert ("example.com", 443, "example.com", None) in keys
    assert ("shop.example.com", 443, "shop.example.com", None) in keys
    assert ("10.0.0.5", 443, "intranet.corp.local", None) in keys
    assert ("mail.example.com", 25, "mail.example.com", "smtp") in keys
    assert ("ldap.corp.local", 389, "ldap.corp.local", "ldap") in keys
    assert ("host.example.com", 3389, "host.example.com", None) in keys
    assert ("2001:db8::10", 443, None, None) in keys
    assert sum(1 for e in eps if e.host.startswith("10.1.0.")) == 2  # /30 -> 2 usable hosts
    assert notes


@pytest.mark.parametrize("bad", ["not a host!", "10.0.0.0/8", "example.com:99999", "x.com bogus=1"])
def test_scope_rejects(bad):
    with pytest.raises(scope.ScopeError):
        scope.parse(bad)


# ------------------------------------------------------------------ wire format
def test_mlkem_key_share_is_well_formed():
    ek = tlsprobe._mlkem_ek(3)
    assert len(ek) == 1184
    for i in range(0, 1152, 3):
        a = ek[i] | ((ek[i + 1] & 0x0F) << 8)
        b = (ek[i + 1] >> 4) | (ek[i + 2] << 4)
        assert a < 3329 and b < 3329
    assert len(tlsprobe.key_share(0x11EC)) == 1216
    assert len(tlsprobe.key_share(0x11ED)) == 97 + 1568


def test_client_hello_structure():
    ch = tlsprobe.client_hello("example.com", [0x11EC, 0x001D], [0x11EC, 0x001D], [0x0304, 0x0303])
    assert ch[0] == 0x16 and struct.unpack("!H", ch[3:5])[0] == len(ch) - 5
    assert ch[5] == 0x01
    assert b"example.com" in ch and len(ch) > 1400
    padded = tlsprobe.client_hello("example.com", [0x001D], [0x001D], [0x0304], pad_to=len(ch))
    assert abs(len(padded) - len(ch)) <= 4


def test_server_hello_parsing():
    exts = struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHH", 0x0033, 2, 0x11EC)
    body = struct.pack("!H", 0x0303) + b"\x11" * 32 + b"\x00" + struct.pack("!H", 0x1301) + b"\x00" + struct.pack("!H", len(exts)) + exts
    r = tlsprobe.ProbeResult("t")
    tlsprobe._parse_server_hello(body, r)
    assert r.version == "TLS 1.3" and r.group == "X25519MLKEM768" and r.outcome == "server_hello"
    hrr = struct.pack("!H", 0x0303) + tlsprobe.HRR_RANDOM + b"\x00" + struct.pack("!H", 0x1301) + b"\x00" + struct.pack("!H", len(exts)) + exts
    r2 = tlsprobe.ProbeResult("t")
    tlsprobe._parse_server_hello(hrr, r2)
    assert r2.outcome == "hrr"


# ------------------------------------------------------------------ roots, chains, AIA safety
def test_bundled_chrome_root_store():
    rs = rootstore.load(include_local=False)
    assert rs.meta["roots"] == rs.counts["chrome"] >= 80
    names = {r["cn"] for r in rs.p256_roots()}
    assert "Amazon Root CA 3" in names


def test_aia_refuses_loopback_and_metadata():
    f = fetch.AIAFetcher(enabled=True)
    for url in ("http://127.0.0.1/x.cer", "http://169.254.169.254/latest/meta-data", "file:///etc/passwd", "ftp://x/y"):
        ok, why = f._allowed(url)
        assert not ok, url


def test_offline_chain_file(tmp_path):
    with lab.Lab() as L:
        pem = (Path(L.tmp.name) / "shop.crt").read_bytes()
        certs = load_many(pem, "file")
        store = rootstore.load(include_local=False, demo_public=L.public_roots)
        from cutover import paths
        cps = paths.build(certs[0], certs[1:], store, None)
        fnd, facts = assess.chain_findings("shop.lab.test", certs, cps)
        assert facts["deadline"] == "breaks"
        assert hostname_matches(certs[0], "shop.lab.test")
        assert not hostname_matches(certs[0], "evil.test")


def test_wildcard_matching():
    with lab.Lab() as L:
        c = load_many((Path(L.tmp.name) / "www.crt").read_bytes(), "file")[0]
    assert hostname_matches(c, "www.lab.test")


# ------------------------------------------------------------------ inventory & discovery
def test_inventory_fixture():
    res = inventory.run([FIX / "inv"], include_trust_store=False, include_code=True)
    titles = [f["title"] for f in res["findings"]]
    assert any("nginx pins key-exchange groups" in t for t in titles)
    assert any("nginx: TLS 1.3 not enabled" in t for t in titles)
    assert any("SSH key exchange pinned" in t for t in titles)
    assert any("SSH host key on P-256" in t for t in titles)
    assert any("Go P-256" in t for t in titles)
    assert any("ES256" in t for t in titles)
    assert res["counts"]["private_keys"] == 1 and res["counts"]["keystores"] == 1
    assert not any("PRIVATE KEY" in json.dumps(f) for f in res["findings"])  # never read


def test_inventory_cert_files(tmp_path):
    with lab.Lab() as L:
        (tmp_path / "shop-fullchain.pem").write_bytes((Path(L.tmp.name) / "shop.crt").read_bytes())
        (tmp_path / "www-fullchain.pem").write_bytes((Path(L.tmp.name) / "www.crt").read_bytes())
        res = inventory.run([tmp_path], include_trust_store=False, include_code=False)
    assert res["counts"]["cert_files"] == 2
    # lab roots aren't public here, so the P-256 chain shows as untrusted (not a false 'clean')
    assert not any(f["severity"] == "good" and "shop" in f["path"] for f in res["findings"])


def test_discover_summary():
    rows = json.loads((FIX / "crtsh.json").read_text())
    s = discover.summarize("example.com", rows)
    names = [n["name"] for n in s["names"]]
    assert "www.example.com" in names and "api.example.com" in names and "mail.example.com" in names
    assert "evil.com" not in names and "old.example.com" not in names  # out of scope / expired
    api = next(n for n in s["names"] if n["name"] == "api.example.com")
    assert api["wildcard"] and api["past_deadline"]
    assert "example.com" in discover.scope_text(s)
    with pytest.raises(ValueError):
        discover.fetch_crtsh("not a domain")


# ------------------------------------------------------------------ web UI security
@pytest.fixture()
def client():
    from cutover.web import create_app
    app = create_app("tok", 8770)
    app.testing = True
    return app.test_client()


def test_web_locked_without_key(client):
    r = client.get("/", base_url="http://127.0.0.1:8770")
    assert r.status_code == 403


def test_web_rejects_foreign_host(client):
    client.get("/login?t=tok", base_url="http://127.0.0.1:8770")
    r = client.get("/", base_url="http://evil.example:8770")
    assert r.status_code == 421


def test_web_login_and_pages(client):
    r = client.get("/login?t=tok", base_url="http://127.0.0.1:8770")
    assert r.status_code == 302
    for path in ("/", "/discover", "/inventory", "/egress", "/help"):
        r = client.get(path, base_url="http://127.0.0.1:8770")
        assert r.status_code == 200, path
        assert "default-src 'none'" in r.headers["Content-Security-Policy"]
        assert r.headers["X-Frame-Options"] == "DENY"


def test_web_post_needs_csrf_and_authorization(client):
    client.get("/login?t=tok", base_url="http://127.0.0.1:8770")
    r = client.post("/scan", data={"scope": "example.com"}, base_url="http://127.0.0.1:8770")
    assert r.status_code == 403  # no CSRF
    import hashlib
    import hmac
    csrf = hmac.new(b"tok", b"cutover-csrf", hashlib.sha256).hexdigest()
    r = client.post("/scan", data={"scope": "example.com", "csrf": csrf}, base_url="http://127.0.0.1:8770")
    assert r.status_code == 400 and b"permission" in r.data  # authorization box not ticked
    r = client.post("/scan", data={"scope": "example.com", "csrf": csrf}, base_url="http://127.0.0.1:8770",
                    headers={"Origin": "http://evil.example"})
    assert r.status_code == 403


def test_deadline_constant():
    assert DEADLINE == datetime(2027, 3, 15, tzinfo=timezone.utc)
    assert DEADLINE - timedelta(days=90) == datetime(2026, 12, 15, tzinfo=timezone.utc)


# ------------------------------------------------------------------ pass 2: hostile servers, edge cases, new features
def test_waf_that_rejects_pq_hello(lab_report):
    _, by = lab_report
    e = by["checkout"]
    assert "PQ-REJECT" in codes(e) and e["facts"]["pq"] == "rejected"
    assert e["probes"]["padded"]["outcome"] == "server_hello"  # it's the group, not the size
    assert e["grade"] == "D"


def test_certificates_grouped(lab_report):
    rep, _ = lab_report
    certs = rep["certificates"]
    assert certs and certs[0]["status"] == "breaks"
    assert rep["summary"]["certificates_to_replace"] >= 1
    assert sum(len(c["endpoints"]) for c in certs) == rep["summary"]["reachable"]


def _raw_server(handler):
    import socket as so
    import threading
    s = so.socket()
    s.setsockopt(so.SOL_SOCKET, so.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            def run(c=c):
                try:
                    handler(c)
                except OSError:
                    pass
                finally:
                    c.close()
            threading.Thread(target=run, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s


@pytest.mark.parametrize("name,handler,expect", [
    ("garbage", lambda c: (c.recv(4096), c.sendall(b"\x00\xff" * 1500)), "not TLS"),
    ("http", lambda c: (c.recv(4096), c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")), "not TLS"),
    ("closer", lambda c: None, ("hung up", "reset")),
    ("alert", lambda c: (c.recv(4096), c.sendall(b"\x15\x03\x03\x00\x02\x02\x28")), "refused every TLS hello"),
    ("flood", lambda c: (c.recv(4096), c.sendall(b"\x16\x03\x03\x40\x00\x02\xff\xff\xff" + b"A" * 0x3ffc
                                                  + (b"\x16\x03\x03\x40\x00" + b"B" * 0x4000) * 20)), "oversized"),
    ("hang", lambda c: __import__("time").sleep(5), "no TLS reply"),
])
def test_hostile_servers_are_handled(name, handler, expect):
    s = _raw_server(handler)
    try:
        port = s.getsockname()[1]
        eps, _ = scope.parse(f"127.0.0.1:{port} name={name}.test")
        t0 = __import__("time").time()
        rep = scan.run(eps, scan.Options(timeout=1.5, pause=0, include_local=False, aia=False))
        e = rep["endpoints"][0]
        expects = expect if isinstance(expect, tuple) else (expect,)
        assert not e["reachable"] and any(x in e["error"] for x in expects), e["error"]
        assert __import__("time").time() - t0 < 10
        for fmt in ("html", "md", "csv", "json"):
            exports.render(rep, fmt)
    finally:
        s.close()


def test_hostile_names_never_execute_or_become_formulas(tmp_path):
    from cryptography import x509 as X
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    root = lab.CA("Evil Root", "<script>alert(1)</script>", "p384")
    key = lab._key("p384")
    cert = (X.CertificateBuilder().subject_name(X.Name([X.NameAttribute(NameOID.COMMON_NAME, '=HYPERLINK("http://x","y")<img src=x onerror=alert(1)>')]))
            .issuer_name(root.name).public_key(key.public_key()).serial_number(5)
            .not_valid_before(lab.NOW - timedelta(days=1)).not_valid_after(lab.NOW + timedelta(days=90))
            .add_extension(X.SubjectAlternativeName([X.DNSName("evil.test")]), False).sign(root.key, hashes.SHA384()))
    c = Cert.from_obj(cert, "presented") if False else load_many(lab._pem(cert), "presented")[0]
    from cutover import paths as P
    store = rootstore.load(include_local=False, demo_public=[load_many(lab._pem(root.cert), "a")[0]])
    cps = P.build(c, [], store, None)
    fnd, facts = assess.chain_findings("evil.test", [c], cps)
    rep = {"meta": {"title": "t", "generated": "2026-12-06T00:00:00+00:00", "version": "x", "days_left": 99, "classification": "TLP:AMBER",
                    "root_store": {}, "options": {"timeout": 1}, "deadline": DEADLINE.isoformat()},
           "summary": dict(scan.EMPTY_SUMMARY), "ca_owners": [], "plan": [], "vendor_asks": [], "refs": {},
           "certificates": [], "endpoints": [{"id": "E001", "target": "evil", "host": "evil.test", "port": 443, "sni": "evil.test",
                                             "starttls": None, "ips": [], "reachable": True, "error": None, "probes": {},
                                             "chain": [c.describe("leaf")], "paths": [], "findings": fnd, "facts": facts, "tls": {},
                                             "grade": "C", "headline": "x", "worst": "medium"}]}
    rep["certificates"] = scan.group_certificates(rep["endpoints"])
    html, _ = exports.render_html(rep)
    assert "<img src=x" not in html.split('id="cutover-data">', 1)[1].split("</script>", 1)[0]
    import csv as C
    import io
    import openpyxl
    for row in C.reader(io.StringIO(exports.to_csv(rep))):
        assert not any(v and v[0] in "=+@" for v in row)
    wb = openpyxl.load_workbook(io.BytesIO(exports.render(rep, "xlsx")[0]))
    for ws in wb:
        for r in ws.iter_rows():
            for cell_ in r:
                assert not (isinstance(cell_.value, str) and cell_.value.startswith("=")), (ws.title, cell_.value)
    for fmt in ("pdf", "docx", "md", "cbom"):
        exports.render(rep, fmt)


def test_scope_edge_cases():
    eps, _ = scope.parse("﻿Example.COM.\r\nbücher.example\nhttp://plain.example.com\na.example.com, b.example.com:8443")
    keys = {(e.host, e.port) for e in eps}
    assert ("example.com", 443) in keys and ("xn--bcher-kva.example", 443) in keys
    assert ("plain.example.com", 443) in keys  # http:// still means "check its HTTPS"
    assert ("b.example.com", 8443) in keys
    for bad in ("example.com:0", "10.0.0.1 name=10.0.0.2", "http://e.com:99999"):
        with pytest.raises(scope.ScopeError):
            scope.parse(bad)
    with pytest.raises(scope.ScopeError):
        scope.parse("example.com", ports=[70000])


def test_all_ips_expansion(monkeypatch):
    monkeypatch.setattr(scan, "_resolve", lambda h: (["192.0.2.10", "192.0.2.11"], None))
    eps, _ = scope.parse("pool.example.com")
    out, note = scan.expand_all_ips(eps)
    assert [(e.host, e.sni) for e in out] == [("192.0.2.10", "pool.example.com"), ("192.0.2.11", "pool.example.com")]
    assert "added 1" in note


def test_cli_bare_host_means_scan(monkeypatch, capsys):
    from cutover import cli
    called = {}
    monkeypatch.setattr(cli, "cmd_scan", lambda a: called.setdefault("targets", a.targets) and 0)
    cli.main(["example.com", "--fast", "--formats", "json"])
    assert called["targets"] == ["example.com"]


def test_web_scope_check_and_bad_numbers(client):
    import hashlib
    import hmac
    client.get("/login?t=tok", base_url="http://127.0.0.1:8770")
    csrf = hmac.new(b"tok", b"cutover-csrf", hashlib.sha256).hexdigest()
    r = client.post("/scope/check", data={"scope": "a.example.com\nmail.example.com:25", "csrf": csrf}, base_url="http://127.0.0.1:8770")
    j = r.get_json()
    assert j["ok"] and j["count"] == 2 and j["starttls"] == 1
    r = client.post("/scope/check", data={"scope": "not a host!", "csrf": csrf}, base_url="http://127.0.0.1:8770")
    assert r.get_json()["ok"] is False
    r = client.post("/scan", data={"scope": "a.example.com", "csrf": csrf, "authorized": "on", "workers": "lots"},
                    base_url="http://127.0.0.1:8770")
    assert r.status_code == 400 and b"must be numbers" in r.data


def test_redaction_is_fast_for_big_scans(lab_report):
    import time as T
    rep, _ = lab_report
    big = json.loads(json.dumps(rep))
    base = big["endpoints"]
    big["endpoints"] = []
    for i in range(400):
        for e in base:
            x = json.loads(json.dumps(e))
            x["host"] = f"10.{i // 250}.{i % 250}.{len(big['endpoints']) % 250}"
            x["target"] = x["host"] + ":443"
            x["ips"] = [x["host"]]
            big["endpoints"].append(x)
    t0 = T.time()
    redact.share_safe(big)
    assert T.time() - t0 < 20


def test_inventory_says_when_it_stopped_early(tmp_path):
    for i in range(30):
        (tmp_path / f"f{i}.py").write_text("x = 1\n")
    res = inventory.run([tmp_path], include_trust_store=False, max_files=10)
    assert res["counts"].get("truncated") and any("Stopped after" in f["title"] for f in res["findings"])


def test_clean_path_preferred_over_p256_cross(lab_report):
    _, by = lab_report
    assert by["portal"]["paths"][0]["p256_cas"] == 0


def test_unreadable_local_cert_is_skipped():
    class Bad:
        class obj:
            @staticmethod
            def public_key():
                raise ValueError("Could not deserialize key data")

        @property
        def spki_sha256(self):
            raise ValueError("Could not deserialize key data")
    assert not rootstore.usable(Bad())
    assert rootstore.RootStore().add(Bad(), "local") is False


def test_share_safe_is_fast_with_many_names():
    import time
    names = [f"host{i}.agency{i % 97}.gov" for i in range(20000)]
    rep = {"meta": {"options": {}, "aia_fetches": [], "scope_notes": []}, "summary": {}, "ca_owners": [],
           "endpoints": [{"target": f"{n}:443", "host": n, "port": 443, "sni": None, "ips": [], "findings": [],
                          "chain": [{"cn": n, "subject": n, "issuer_cn": "Public CA", "issuer": "Public CA",
                                     "sans": [n, "*." + n], "role": "leaf"}], "paths": []} for n in names[:3000]]}
    t = time.time()
    out = json.dumps(redact.share_safe(rep))
    assert time.time() - t < 30
    assert "agency" not in out
