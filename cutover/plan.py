"""Turn findings into a dated plan and ready-to-send questions for CAs and vendors."""
from __future__ import annotations

from datetime import datetime, timezone

from . import DEADLINE, RENEWAL_CUTOFF


def _eps(report: dict, *codes: str) -> list[str]:
    return [e["target"] for e in report["endpoints"] if any(f["code"] in codes for f in e["findings"])]


def build(report: dict) -> list[dict]:
    now = datetime.now(timezone.utc)
    s = report["summary"]
    phases = []

    def item(text, eps=None, why="", owner="", unit="endpoint"):
        return {"text": text, "endpoints": (eps or [])[:50], "count": len(eps or []), "why": why, "owner": owner,
                "unit": unit}

    p1 = []
    renew = _eps(report, "DL-RENEW")
    brk = _eps(report, "DL-BREAK")
    if renew or brk:
        p1.append(item("Stop renewals that land on a P-256 CA chain: switch the issuing CA, chain or ACME "
                       "preferred-chain/key-type setting for these endpoints.", renew + brk,
                       "A 90-day certificate issued on or after 15 Dec 2026 from a P-256 CA is still valid on 15 Mar "
                       "2027, so it breaks that day.", "Whoever owns certificate renewals (PKI, web, platform team)"))
    if s["unreachable"]:
        p1.append(item("Re-check endpoints CUTOVER couldn't reach (wrong port, needs STARTTLS, or blocked from "
                       "where you ran it). Run from inside the network too.",
                       [e["target"] for e in report["endpoints"] if not e["reachable"]]))
    p1.append(item("Widen the inventory: add every public hostname (use 'cutover discover' for Certificate "
                   "Transparency), internal portals, VPN/SSO pages, APIs, mail and LDAP, and apps built on WebView2."))
    label1 = "Now, before 15 Dec 2026" if now < RENEWAL_CUTOFF else "Now (the 15 Dec renewal cutoff has passed)"
    phases.append({"phase": label1, "due": RENEWAL_CUTOFF.date().isoformat(), "items": p1})

    p2 = []
    if brk:
        ncert = sum(1 for c in report.get("certificates", []) if c["status"] == "breaks")
        p2.append(item("Replace every certificate that breaks on 15 March with one from a chain that has no "
                       "P-256 CA key, and install the full chain."
                       + (f" That's {ncert} certificate(s) across these endpoints (see the Certificates tab)." if ncert else ""),
                       brk, owner="Certificate owners; your CA account manager"))
    served = _eps(report, "DL-SERVED")
    if served:
        p2.append(item("Fix servers that still send a P-256 intermediate even though a clean path exists.", served,
                       "Apps, scripts and devices use exactly the chain the server sends."))
    inc = _eps(report, "CHAIN-INCOMPLETE")
    if inc:
        p2.append(item("Install the missing intermediates (the chain only worked because CUTOVER downloaded them).", inc))
    exp = _eps(report, "CERT-EXPIRED", "CERT-SOON")
    if exp:
        p2.append(item("Renew expired or nearly expired certificates, onto a non-P-256 chain.", exp))
    if report.get("ca_owners"):
        p2.append(item("Send the CA questions (Vendor asks tab) to each CA listed and get dates in writing.",
                       [o["owner"] for o in report["ca_owners"]], unit="CA"))
    phases.append({"phase": "By 31 Jan 2027", "due": "2027-01-31", "items": p2 or [item("Nothing deadline-related found in this scope. Keep widening the inventory.")]})

    p3 = [item("Re-scan everything and compare with this baseline ('cutover diff old.json new.json'); nothing "
               "should still be marked 'Breaks on 15 Mar 2027'."),
          item("Test critical sites and internal apps in current Chrome and Edge, including WebView2-based apps."),
          item("Brief the help desk: what the full-page certificate warning looks like and who to escalate to.")]
    phases.append({"phase": "By 1 Mar 2027 (two-week buffer)", "due": "2027-03-01", "items": p3})

    p4 = []
    priv = _eps(report, "DL-PRIVATE", "CHAIN-UNTRUSTED")
    if priv:
        p4.append(item("Plan a new internal CA hierarchy on P-384 (CNSA 1.0) for these chains; Google hasn't said "
                       "privately installed roots are exempt.", priv, owner="Internal PKI owner"))
    broken = _eps(report, "PQ-PATH", "PQ-REJECT")
    if broken:
        p4.append(item("Fix whatever breaks the post-quantum hello (firewall, IPS, TLS inspection, load balancer, "
                       "old server stack).", broken, "Browsers already send it; broken paths mean failures or slow fallbacks."))
    nopq = _eps(report, "PQ-NONE", "PQ-NOTPREF", "PQ-NOTLS13")
    if nopq:
        p4.append(item("Turn on X25519MLKEM768 (and TLS 1.3 where it's missing) on these endpoints.", nopq,
                       "Protects today's recorded traffic against later quantum decryption."))
    p4.append(item("Keep a cryptographic bill of materials (the CBOM export) and update it each quarter; it's "
                   "the evidence federal and enterprise reviewers increasingly ask for."))
    p4.append(item("Track post-quantum certificates: browsers are heading to Merkle Tree Certificates for the public "
                   "web; ML-DSA certificates are for connections you control at both ends (mTLS, internal links) for now."))
    phases.append({"phase": "2027 and on: post-quantum", "due": "", "items": p4})
    return phases


def vendor_asks(report: dict) -> list[dict]:
    out = []
    dl = DEADLINE.strftime("%d %B %Y")
    for o in report.get("ca_owners", []):
        cas = ", ".join(o["p256_cas"]) or "a P-256 issuing CA"
        eps = o["endpoints"]
        listed = "\n".join(f"  - {e}" for e in eps[:25]) + (f"\n  - ...and {len(eps) - 25} more" if len(eps) > 25 else "")
        body = (f"Hello,\n\nChrome and Edge plan to stop trusting certificate chains that rely on an ECDSA P-256 CA key "
                f"on {dl}. Our certificates for the endpoints below chain through {cas}:\n\n{listed}\n\n"
                "Could you tell us:\n"
                "1. Which of your issuing CAs and chains have no P-256 key (P-384 or RSA), and how we switch our "
                "account / order / ACME profile to them?\n"
                "2. Whether renewals and reissues after 15 December 2026 will move to those chains automatically, "
                "or need action from us?\n"
                "3. Your timeline for post-quantum certificates (ML-DSA, Merkle Tree Certificates) and hybrid "
                "key exchange on any hosting or CDN you run for us?\n"
                "4. Whether reissuing onto a new chain is free under our current agreement?\n\nThank you.")
        out.append({"to": o["owner"], "subject": f"Moving our certificates off P-256 CA keys before {dl}",
                    "body": body, "endpoints": len(eps)})
    if any(f["code"] in ("PQ-PATH", "PQ-REJECT") for e in report["endpoints"] for f in e["findings"]):
        out.append({"to": "Network / security appliance vendors (firewall, IPS, TLS inspection, load balancer)",
                    "subject": "Support for post-quantum TLS ClientHellos (X25519MLKEM768)",
                    "body": ("Hello,\n\nCurrent Chrome, Edge and Firefox send a larger TLS ClientHello with the hybrid "
                             "post-quantum group X25519MLKEM768 (codepoint 0x11EC). In our network this hello fails while "
                             "a normal-size hello succeeds. Please confirm:\n"
                             "1. Which firmware/software version handles ClientHellos that span more than one packet "
                             "and unknown key-exchange groups correctly?\n"
                             "2. Whether your TLS inspection feature can negotiate X25519MLKEM768 on both sides, and "
                             "from which version?\n3. Whether your device uses P-256 keys for any CA it uses to re-sign "
                             "traffic, and how we change that before 15 March 2027?\n\nThank you."),
                    "endpoints": len(_eps(report, "PQ-PATH", "PQ-REJECT"))})
    if any(f["code"] in ("PQ-NONE", "PQ-NOTLS13", "PQ-NOTPREF") for e in report["endpoints"] for f in e["findings"]):
        out.append({"to": "Hosting, CDN, load balancer and application vendors",
                    "subject": "Post-quantum key exchange (X25519MLKEM768) on services you run for us",
                    "body": ("Hello,\n\nWe're enabling post-quantum hybrid key exchange (X25519MLKEM768, TLS 1.3) "
                             "across our services. For the services you provide, please tell us:\n"
                             "1. Is X25519MLKEM768 supported and preferred today? If not, when?\n"
                             "2. Which TLS policy/setting turns it on, and does it change anything for older clients?\n"
                             "3. Your plan for ML-KEM-1024 (CNSA 2.0) and post-quantum certificates.\n\nThank you."),
                    "endpoints": len(_eps(report, "PQ-NONE", "PQ-NOTLS13", "PQ-NOTPREF"))})
    return out
