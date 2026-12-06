"""Turn raw observations into findings people can act on. Every finding says what it means and
what to do, in plain language. Severity: critical > high > medium > low > info, plus 'good'."""
from __future__ import annotations

from datetime import timedelta

from . import DEADLINE, RENEWAL_CUTOFF
from .certs import Cert, hostname_matches, now
from .paths import CertPath

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "good": 5}
GRADE_ORDER = "ABCDF"


def F(code, sev, title, detail, fix="", refs=None):
    return {"code": code, "severity": sev, "title": title, "detail": detail, "fix": fix, "refs": refs or []}


def _names(certs: list[Cert]) -> str:
    return "; ".join(f"{c.describe()['cn']} ({c.key['label']})" for c in certs)


def _fmt(d) -> str:
    return d.strftime("%d %b %Y")


def chain_findings(host: str | None, presented: list[Cert], paths: list[CertPath],
                   public_address: bool = False) -> tuple[list[dict], dict]:
    out: list[dict] = []
    facts: dict = {"anchor_store": "none", "deadline": "unknown"}
    if not presented:
        return [F("CHAIN-NONE", "high", "No certificate could be read",
                  "CUTOVER couldn't read a certificate from this endpoint, so the deadline can't be checked.",
                  "Check the port and protocol (STARTTLS?) and try again.")], facts
    leaf = presented[0]
    t = now()
    chrome = [p for p in paths if p.store == "chrome"]
    private = [p for p in paths if p.store in ("local", "extra")]
    best = (chrome or private or paths or [None])[0]
    facts["anchor_store"] = best.store if best else "none"
    facts["anchor"] = best.anchor.cert.describe()["cn"] if best and best.anchor else None
    leaf_after_deadline = leaf.not_after >= DEADLINE
    if public_address and not chrome and best is not None and best.store == "local":
        facts["intercepted"] = True
        out.append(F("CHAIN-INTERCEPTED", "medium", "TLS is being intercepted between you and this server",
                     f"This public address answered with a certificate re-signed by "
                     f"{best.anchor.cert.describe()['cn'] if best.anchor else 'a local CA'}, a root only this computer "
                     "trusts (TLS inspection, proxy or security software). The chain and post-quantum results below "
                     "describe that device, not the real server.",
                     "Re-scan from a network without inspection (or exempt this host) to see the real chain. If the "
                     "inspection CA uses a P-256 key, ask the vendor how to move it before 15 March 2027."))

    # ---------------- the 15 March 2027 rule (chains to the Chrome Root Store)
    if chrome:
        clean = [p for p in chrome if not p.p256_cas]
        dirty = [p for p in chrome if p.p256_cas]
        on_path = {c.sha256 for p in paths for c in p.certs}
        presented_p256 = [c for c in presented[1:] if c.is_p256 and c.is_ca and c.sha256 in on_path]
        if not clean:
            bad = dirty[0].p256_cas
            if leaf_after_deadline:
                facts["deadline"] = "breaks"
                out.append(F("DL-BREAK", "critical", "Breaks in Chrome and Edge on 15 March 2027",
                             f"Every path from this certificate to a Chrome-trusted root goes through a CA with an "
                             f"ECDSA P-256 key: {_names(bad)}. The certificate is valid until {_fmt(leaf.not_after)}, "
                             f"so on 15 March 2027 visitors get a full-page warning instead of the site.",
                             "Get a replacement certificate from a CA whose chain has no P-256 key (P-384 or RSA) "
                             "and install it with its full chain before 15 March 2027. Many CAs that run P-256 "
                             "intermediates also run P-384 or RSA ones: ask for those.",
                             ["chrome-p256"]))
            else:
                facts["deadline"] = "renewal"
                issued_after = leaf.not_before >= RENEWAL_CUTOFF
                life = (leaf.not_after - leaf.not_before).days
                renew_hint = (f" Automated renewals usually happen about {max(1, life // 3)} days before expiry, so "
                              f"expect the next one around {_fmt(leaf.not_after - timedelta(days=max(1, life // 3)))}."
                              if life <= 120 else "")
                out.append(F("DL-RENEW", "high", "Fine today; the renewal will break if it comes from the same CA",
                             f"This certificate expires {_fmt(leaf.not_after)}, before the 15 March 2027 cutoff, but it "
                             f"chains through a P-256 CA ({_names(bad)}). Any renewal from that CA issued on or after "
                             f"15 December 2026 will still be valid on 15 March 2027 and will stop working in Chrome and Edge."
                             + (" It was issued after 15 December, so check how it renews." if issued_after else "")
                             + renew_hint,
                             "Change the renewal now: pick a non-P-256 chain or issuing CA in your CA account, or in "
                             "your ACME client (key type / preferred chain) so the next certificate doesn't land on it.",
                             ["chrome-p256"]))
        else:
            facts["deadline"] = "clean"
            if presented_p256:
                out.append(F("DL-SERVED", "medium", "Your server sends a P-256 CA certificate",
                             f"A Chrome-trusted path without P-256 exists, but the server hands out "
                             f"{_names(presented_p256)}. Browsers may build around it; many other TLS clients "
                             f"(apps, scripts, devices) use exactly what the server sends.",
                             "Serve the chain that avoids P-256: update the intermediate bundle on the server or load balancer."))
    elif private:
        p = private[0]
        if p.p256_cas:
            facts["deadline"] = "private-p256"
            out.append(F("DL-PRIVATE", "medium", "Private or internal chain uses P-256 CA keys",
                         f"This chain ends at a root your computer trusts but Chrome's root store doesn't "
                         f"({p.anchor.cert.describe()['cn'] if p.anchor else 'unknown'}), and it uses P-256 CA keys: "
                         f"{_names(p.p256_cas)}. Chrome's enforcement details describe chains to Chrome Root Store "
                         f"roots; Google hasn't said whether privately installed roots are exempt, so don't count on it.",
                         "Plan to reissue this CA hierarchy with P-384 (CNSA 1.0) keys, starting with the issuing "
                         "CAs that serve browsers and WebView2 apps. Test with current Chrome/Edge before March.",
                         ["chrome-p256", "nsa"]))
        else:
            facts["deadline"] = "private-clean"
    else:
        facts["deadline"] = "untrusted"
        p256_in_chain = [c for c in presented[1:] if c.is_p256]
        why = "; ".join(dict.fromkeys(n for p in paths for n in p.notes))
        out.append(F("CHAIN-UNTRUSTED", "medium", "Chain doesn't reach a root CUTOVER knows",
                     "No path to the Chrome Root Store or to this computer's trusted roots. It's probably an internal "
                     "CA" + (f" and it includes P-256 CA keys: {_names(p256_in_chain)}" if p256_in_chain else "") + "."
                     + (f" ({why}.)" if why else ""),
                     "Re-run with --ca-bundle pointing at your internal root(s) to check that hierarchy, or fix the chain."))

    on_any = {c.sha256 for p in paths for c in p.certs}
    stray = [c for c in presented[1:] if c.sha256 not in on_any]
    if stray:
        out.append(F("CHAIN-EXTRA", "low", f"Server sends {len(stray)} certificate(s) that aren't part of its chain",
                     "Not used by any path to a root: " + "; ".join(c.describe()["cn"] for c in stray[:4])
                     + (f" and {len(stray) - 4} more" if len(stray) > 4 else "") + ". Harmless to browsers, but it "
                     "bloats every handshake and confuses some clients.",
                     "Trim the certificate bundle on the server to the leaf and its real intermediates."))

    # ---------------- certificate hygiene
    if leaf.not_after < t:
        out.append(F("CERT-EXPIRED", "critical", "Certificate has expired", f"Expired {_fmt(leaf.not_after)}.",
                     "Renew it now, from a CA chain without P-256 keys."))
    elif leaf.not_before > t:
        out.append(F("CERT-NOTYET", "high", "Certificate isn't valid yet", f"Valid from {_fmt(leaf.not_before)}.",
                     "Check the server clock and the certificate dates."))
    elif leaf.not_after - t < timedelta(days=21):
        out.append(F("CERT-SOON", "medium", "Certificate expires within 3 weeks",
                     f"Expires {_fmt(leaf.not_after)}.", "Renew it, and choose a non-P-256 chain when you do."))
    if host and not hostname_matches(leaf, host):
        out.append(F("CERT-NAME", "medium", "Certificate name doesn't match",
                     f"{host} isn't among the names on the certificate ({', '.join(leaf.sans[:5]) or 'none'}).",
                     "If this endpoint serves several names, add a name=<hostname> to the scope line to test the right one."))
    if best and best.used_aia:
        out.append(F("CHAIN-INCOMPLETE", "medium", "Server sends an incomplete chain",
                     "CUTOVER had to download a missing intermediate (AIA). Chrome can sometimes do this; many apps, "
                     "devices and scripts can't.", "Install the full intermediate chain on the server."))
    k = leaf.key
    if k["alg"] == "RSA" and (k["bits"] or 0) < 2048:
        out.append(F("KEY-WEAK", "high", f"Weak server key ({k['label']})", "RSA keys under 2048 bits are no longer accepted by browsers.",
                     "Generate a new key (P-384 or RSA-3072) and reissue."))
    if "sha1" in leaf.sig_alg.lower():
        out.append(F("SIG-SHA1", "high", "SHA-1 signature", "Browsers reject SHA-1 signed server certificates.",
                     "Reissue with SHA-256 or better."))
    if leaf.is_p256:
        out.append(F("KEY-LEAF-P256", "info", "Server key is P-256 (not affected on 15 March)",
                     "The 15 March 2027 rule is about CA keys. Your own P-256 server key keeps working for now, but "
                     "Mozilla has called P-256 weaker and the NSA advisory points the same way.",
                     "Move to P-384 or RSA-3072 at your next planned renewal.", ["nsa"]))
    rsa2048_cas = [c for c in (best.ca_certs if best else []) if c.key["alg"] == "RSA" and c.key["bits"] == 2048]
    if rsa2048_cas:
        out.append(F("CA-RSA2048", "info", "RSA-2048 CA key in the chain",
                     f"{_names(rsa2048_cas)}. Not affected by the March rule, but it's on the list of keys being "
                     "described as weaker.", "Prefer CAs with P-384 or RSA-4096 keys when you next change."))
    return out, facts


def pq_findings(probes: dict) -> tuple[list[dict], dict]:
    c, b = probes.get("classic"), probes.get("browser")
    pq, kd, cn, pad = probes.get("pq_only"), probes.get("kyber_draft"), probes.get("cnsa"), probes.get("padded")
    out: list[dict] = []
    facts = {"pq": "unknown", "tls13": None, "negotiated": None, "path_broken": False}
    hello = ("server_hello", "hrr")
    if c and c.outcome == "alert" and (not b or b.outcome not in hello):
        out.append(F("TLS-REFUSED", "medium", f"Server refused CUTOVER's TLS hellos ({c.alert})",
                     "Every hand-built hello got a TLS alert back, so post-quantum support couldn't be tested. Usual "
                     "causes: the server wants a different name (add name=<hostname> to the scope line), it only "
                     "accepts unusual ciphers or curves (very old or locked-down), or it isn't the service you expect.",
                     "Check the name and the service on this port; if it's a legacy box, it's also a TLS upgrade candidate."))
        return out, facts
    if not c or c.outcome not in hello:
        if b and b.outcome in hello:
            c = b
        else:
            return out, facts
    facts["tls13"] = c.version == "TLS 1.3" or bool(b and b.version == "TLS 1.3")
    if b:
        facts["negotiated"] = b.group
    pq_supported = bool(pq and pq.outcome in ("server_hello", "hrr") and pq.group_id == 0x11EC)

    if b and b.outcome == "alert":
        facts["pq"] = "rejected"
        facts["path_broken"] = True
        out.append(F("PQ-REJECT", "high", f"The server rejects today's browser hello ({b.alert})",
                     "A classic hello works, but the hello current Chrome, Edge and Firefox send (offering "
                     "X25519MLKEM768) gets a TLS alert instead of the server just ignoring the group it doesn't know. "
                     "Visitors on current browsers may fail to connect."
                     + (" A classic hello padded to the same size worked, so it's the new group code, not the size."
                        if pad is not None and pad.answered else ""),
                     "Update the server or the device in front of it (load balancer, WAF, TLS inspection). A TLS stack "
                     "that doesn't support post-quantum must still ignore unknown groups.", ["pq-tldr"]))
    elif b and b.outcome not in hello:
        facts["path_broken"] = True
        facts["pq"] = "path-broken"
        size_problem = pad is not None and not pad.answered
        out.append(F("PQ-PATH", "high", "Something breaks the post-quantum handshake",
                     f"A normal-size TLS hello works, but the bigger hello today's Chrome, Edge and Firefox send "
                     f"(X25519MLKEM768, {b.hello_bytes} bytes) got: {b.outcome}"
                     + (f" ({b.error})" if b.error else "") + ". "
                     + ("A classic hello padded to the same size also failed, so it's the size: something in the path "
                        "(firewall, IPS, load balancer, TLS inspection, MTU) can't handle a hello split across packets."
                        if size_problem else
                        "A classic hello padded to the same size worked, so it's the post-quantum group itself: the "
                        "server or a device in front of it rejects an unfamiliar key-exchange code instead of ignoring it."
                        if pad is not None else ""),
                     "Find the device in the path (test from inside and outside your network) and update it. Vendors "
                     "fixed many of these in 2024-2025 when browsers turned post-quantum on by default.",
                     ["pq-tldr"]))
    elif not facts["tls13"]:
        facts["pq"] = "no-tls13"
        out.append(F("PQ-NOTLS13", "high", f"No TLS 1.3 (best offered: {c.version})",
                     "Post-quantum key exchange only exists in TLS 1.3, so this endpoint can't protect today's traffic "
                     "from 'harvest now, decrypt later'.",
                     "Enable TLS 1.3 (OpenSSL 1.1.1+, Windows Server 2022+, current load balancers/CDNs)."))
    elif b and b.group_id == 0x11EC:
        facts["pq"] = "yes"
        out.append(F("PQ-OK", "good", "Post-quantum key exchange in use (X25519MLKEM768)",
                     "With a browser-like hello the server chose X25519MLKEM768"
                     + (f" ({b.ms} ms vs {c.ms} ms classic)" if b.ms is not None and c.ms is not None else "") + ".", ""))
    elif pq_supported:
        facts["pq"] = "supported-not-preferred"
        out.append(F("PQ-NOTPREF", "low", "Supports post-quantum but picks classical",
                     f"The server accepts X25519MLKEM768 when it's the only choice, but chose {b.group if b else 'a classical group'} "
                     "when offered both, as browsers do.",
                     "Put X25519MLKEM768 first in the server's group list (e.g. nginx ssl_ecdh_curve, HAProxy curves, "
                     "Apache SSLOpenSSLConfCmd Curves).", ["pq-tldr"]))
    else:
        facts["pq"] = "no"
        draft = bool(kd and kd.outcome in ("server_hello", "hrr") and kd.group_id == 0x6399)
        out.append(F("PQ-NONE", "medium", "No post-quantum key exchange",
                     "The server doesn't accept X25519MLKEM768, so recorded traffic could be decrypted later by a "
                     "quantum computer ('harvest now, decrypt later')."
                     + (" It still speaks the obsolete Kyber draft, which current browsers no longer send." if draft else ""),
                     "Upgrade the TLS stack: OpenSSL 3.5+ and Go 1.24+ enable X25519MLKEM768 by default, as does "
                     "BoringSSL. For load balancers and CDNs, look for a post-quantum TLS policy.", ["pq-tldr"]))
    if cn is not None and cn.outcome in ("server_hello", "hrr") and cn.group_id in (0x11ED, 0x0202):
        facts["cnsa"] = cn.group
        out.append(F("PQ-CNSA", "good", f"Also accepts {cn.group} (ML-KEM-1024)",
                     "Useful for CNSA 2.0 / federal profiles that call for ML-KEM-1024.", ""))
    if b and b.answered and c.ms is not None and b.ms is not None and b.ms > c.ms + 400:
        out.append(F("PQ-SLOW", "low", "Post-quantum handshake is much slower",
                     f"{b.ms} ms with the browser hello vs {c.ms} ms classic. Can point to a HelloRetryRequest "
                     "round-trip or a struggling device in the path.", "Check the server's preferred groups."))
    return out, facts


def grade(findings: list[dict], reachable: bool) -> str:
    if not reachable:
        return "?"
    codes = {f["code"] for f in findings}
    g = "A"

    def cap(x):
        nonlocal g
        if GRADE_ORDER.index(x) > GRADE_ORDER.index(g):
            g = x
    if codes & {"PQ-NONE", "PQ-NOTPREF"} or "PQ-OK" not in codes:
        cap("B")
    if codes & {"DL-SERVED", "DL-PRIVATE", "CHAIN-INCOMPLETE", "CERT-NAME", "CHAIN-UNTRUSTED", "CERT-SOON",
                 "CHAIN-INTERCEPTED"}:
        cap("C")
    if codes & {"DL-RENEW", "PQ-PATH", "PQ-REJECT", "PQ-NOTLS13", "KEY-WEAK", "SIG-SHA1", "CERT-NOTYET", "CHAIN-NONE", "TLS-REFUSED"}:
        cap("D")
    if codes & {"DL-BREAK", "CERT-EXPIRED"}:
        cap("F")
    return g


def headline(findings: list[dict], reachable: bool, error: str | None) -> str:
    if not reachable:
        return error or "Unreachable"
    codes = {f["code"] for f in findings}
    for code, text in (("DL-BREAK", "Breaks on 15 Mar 2027"), ("CERT-EXPIRED", "Certificate expired"),
                       ("DL-RENEW", "Renewal will break"), ("PQ-PATH", "Post-quantum handshake broken in path"),
                       ("PQ-REJECT", "Rejects the browser post-quantum hello"),
                       ("PQ-NOTLS13", "No TLS 1.3"), ("DL-PRIVATE", "Internal chain on P-256"),
                       ("CHAIN-INTERCEPTED", "TLS intercepted in path"), ("DL-SERVED", "Serves a P-256 CA cert"),
                       ("CHAIN-UNTRUSTED", "Unknown/internal chain"),
                       ("KEY-WEAK", "Weak server key"), ("SIG-SHA1", "SHA-1 signature"), ("CERT-NOTYET", "Not valid yet"),
                       ("CHAIN-INCOMPLETE", "Incomplete chain"), ("CERT-NAME", "Name mismatch"),
                       ("CERT-SOON", "Expires within 3 weeks"), ("CHAIN-NONE", "No certificate read"),
                       ("TLS-REFUSED", "Server refused the TLS hello")):
        if code in codes:
            return text
    pq = "PQ ready" if "PQ-OK" in codes else ("PQ supported" if "PQ-NOTPREF" in codes else "No PQ")
    return f"Chain clean · {pq}"


REFS = {
    "chrome-p256": {"title": "Chrome will stop trusting P-256 CAs on 15 March 2027 (ctlogs.dev analysis, CA list)",
                    "url": "https://ctlogs.dev/blog/post-quantum-tls-certificates"},
    "nsa": {"title": "Is P-256 broken? The NSA advisory and the browser response (postquantum.com)",
            "url": "https://postquantum.com/post-quantum/is-p256-broken/"},
    "pq-tldr": {"title": "tldr.fail: what breaks when TLS ClientHellos get bigger", "url": "https://tldr.fail/"},
    "cf-pq": {"title": "Cloudflare: post-quantum support across products", "url": "https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/"},
    "chrome-store": {"title": "Chrome Root Store (Chromium source)", "url": "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/"},
}
