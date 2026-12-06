"""Inside-the-house inventory: read-only, offline.

- This computer's trust store: roots Chrome's store doesn't have (enterprise, private, TLS
  inspection) and any P-256 CA keys.
- Folders you point at: certificate files (checked against the 15 March 2027 rule offline),
  keystores (listed, never opened), private keys (counted, never read), server/SSH configs that pin
  key-exchange groups, SSH host keys, and source code that hard-codes P-256.

Nothing is changed and nothing leaves the machine."""
from __future__ import annotations

import os
import re
from pathlib import Path

from . import assess, paths, rootstore
from .certs import load_many

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
             ".pytest_cache", "dist", "build", ".idea", ".vscode", "site-packages", "$Recycle.Bin", "Windows"}
CERT_EXT = {".pem", ".crt", ".cer", ".der", ".p7b", ".p7c", ".ca-bundle", ".chain", ".cert"}
STORE_EXT = {".p12", ".pfx", ".jks", ".keystore", ".jceks", ".bks"}
KEY_EXT = {".key"}
CODE_EXT = {".py", ".go", ".java", ".kt", ".cs", ".js", ".ts", ".mjs", ".rb", ".php", ".c", ".cc", ".cpp", ".h",
            ".hpp", ".rs", ".swift", ".scala", ".yaml", ".yml", ".json", ".toml", ".tf", ".ps1", ".sh", ".ini", ".xml",
            ".properties", ".env.example", ".cfg"}
CONF_NAMES = re.compile(r"(nginx|apache2?|httpd|ssl|haproxy|openssl|sshd?_config|caddy|envoy|traefik|lighttpd).*|.*\.(conf|cnf|cfg)$", re.I)
MAX_TEXT = 5 * 1024 * 1024
CODE_PATTERNS = [
    (re.compile(r"\b(secp256r1|prime256v1)\b"), "P-256 curve by name"),
    (re.compile(r"\b(elliptic|ecdh|ecdsa)\.P256\(\)"), "Go P-256"),
    (re.compile(r"\bSECP256R1\(\)"), "Python cryptography P-256"),
    (re.compile(r"\bnistP256\b"), ".NET nistP256"),
    (re.compile(r"\bNID_X9_62_prime256v1\b"), "OpenSSL C P-256"),
    (re.compile(r"[\"']ES256[\"']"), "JOSE/JWT ES256 (ECDSA P-256)"),
    (re.compile(r"ECGenParameterSpec\(\s*\"(secp256r1|P-256|NIST P-256)\""), "Java P-256 key generation"),
]
PQ_GROUP = "X25519MLKEM768"


def F(cat, sev, title, path, detail, fix="", line=None, item=None):
    return {"category": cat, "severity": sev, "title": title, "path": str(path), "line": line,
            "detail": detail, "fix": fix, "item": item}


def trust_store(store: rootstore.RootStore) -> list[dict]:
    out = []
    chrome_spki = {a.cert.spki_sha256 for a in store.by_spki.values() if a.store == "chrome"}
    others = []
    for a in store.by_spki.values():
        if a.store != "local" or a.cert.spki_sha256 in chrome_spki:
            continue
        d = a.cert.describe()
        if a.cert.is_p256:
            out.append(F("trust-store", "medium", "Locally trusted root (not in Chrome's store) with a P-256 key",
                         "this computer", f"{d['cn']} ({d['org'] or 'no org'}), valid to {d['not_after'][:10]}. Likely an "
                         "internal, enterprise or TLS-inspection CA.",
                         "If it's yours, plan a P-384 replacement; if it's an inspection or security product, ask the vendor.",
                         item=d))
        else:
            others.append(f"{d['cn']} ({d['key']['label']})")
    if others:
        out.append(F("trust-store", "info", f"{len(others)} trusted root(s) here that Chrome's store doesn't have",
                     "this computer", "Usually your OS vendor's extra public roots, plus any enterprise, internal or "
                     "TLS-inspection CAs someone added: " + "; ".join(sorted(others)[:40])
                     + (f"; and {len(others) - 40} more" if len(others) > 40 else "") + ".",
                     "Check that you recognise every non-public one."))
    for c in store.intermediates:
        if c.is_p256 and c.is_ca:
            d = c.describe()
            out.append(F("trust-store", "low", "P-256 intermediate CA in this computer's store", "this computer",
                         f"{d['cn']} issued by {d['issuer_cn']}.", item=d))
    p256 = [a.cert.describe()["cn"] for a in store.by_spki.values() if a.store == "chrome" and a.cert.is_p256]
    if p256:
        out.append(F("trust-store", "info", "Chrome Root Store roots with P-256 keys (affected by the March rule)",
                     "Chrome Root Store", "; ".join(p256) + ". Anything chaining to them breaks in Chrome/Edge from "
                     "15 March 2027 - but most affected chains break because of a P-256 intermediate.", ""))
    return out


def _cert_file(p: Path, blob: bytes, store) -> list[dict]:
    certs = load_many(blob, "file")
    if not certs:
        return []
    leaves = [c for c in certs if not c.is_ca]
    out = []
    if leaves:
        leaf = leaves[0]
        others = [c for c in certs if c is not leaf]
        cps = paths.build(leaf, others, store, None)
        fnd, facts = assess.chain_findings(None, [leaf] + others, cps)
        d = leaf.describe("leaf")
        for f in fnd:
            if f["severity"] in ("info",) and f["code"] not in ("KEY-LEAF-P256",):
                continue
            out.append(F("certificate-file", f["severity"], f["title"], p, f["detail"], f["fix"],
                         item={"cn": d["cn"], "key": d["key"]["label"], "not_after": d["not_after"][:10],
                               "deadline": facts.get("deadline"), "code": f["code"]}))
        if not fnd:
            out.append(F("certificate-file", "good", "Certificate chain is clean for 15 March 2027", p,
                         f"{d['cn']} ({d['key']['label']}), valid to {d['not_after'][:10]}.",
                         item={"cn": d["cn"], "key": d["key"]["label"], "deadline": facts.get("deadline")}))
    else:
        for c in certs:
            if c.is_p256:
                d = c.describe()
                out.append(F("certificate-file", "medium", "CA certificate with a P-256 key", p,
                             f"{d['cn']} issued by {d['issuer_cn']}, valid to {d['not_after'][:10]}.",
                             "If this CA issues certificates browsers or WebView2 apps see, move it to P-384.",
                             item={"cn": d["cn"], "key": d["key"]["label"]}))
    return out


def _groups_missing_pq(val: str) -> bool:
    return PQ_GROUP.lower() not in val.lower()


def _config(p: Path, text: str) -> list[dict]:
    out = []
    lines = text.splitlines()
    name = p.name.lower()
    is_ssh = "ssh" in name and "config" in name
    for i, raw in enumerate(lines, 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith("ssl_ecdh_curve"):
            if _groups_missing_pq(line):
                out.append(F("config", "medium", "nginx pins key-exchange groups without post-quantum", p,
                             f"`{line}` - even after upgrading OpenSSL, this list keeps X25519MLKEM768 off.",
                             "Use: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;  (needs OpenSSL 3.5+)", i))
        elif low.startswith("ssl_protocols") and "tlsv1.3" not in low:
            out.append(F("config", "high", "nginx: TLS 1.3 not enabled", p, f"`{line}`",
                         "Add TLSv1.3: ssl_protocols TLSv1.2 TLSv1.3;", i))
        elif re.match(r"sslopensslconfcmd\s+(curves|groups)", low):
            if _groups_missing_pq(line):
                out.append(F("config", "medium", "Apache pins key-exchange groups without post-quantum", p, f"`{line}`",
                             "Put X25519MLKEM768 first: SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1", i))
        elif low.startswith("sslprotocol") and ("-tlsv1.3" in low or ("all" not in low and "tlsv1.3" not in low)):
            out.append(F("config", "high", "Apache: TLS 1.3 not enabled", p, f"`{line}`",
                         "SSLProtocol -all +TLSv1.2 +TLSv1.3", i))
        elif re.match(r"(ssl-default-bind-curves|ssl-default-server-curves)\b", low) or re.search(r"\bcurves\s+\S", low) and "bind" in low:
            if _groups_missing_pq(line):
                out.append(F("config", "medium", "HAProxy pins curves without post-quantum", p, f"`{line}`",
                             "Add X25519MLKEM768 first (HAProxy built with OpenSSL 3.5+ or AWS-LC).", i))
        elif re.search(r"\bssl-max-ver\s+tlsv1\.[0-2]\b", low):
            out.append(F("config", "high", "HAProxy caps TLS below 1.3", p, f"`{line}`", "Remove ssl-max-ver or set TLSv1.3.", i))
        elif re.match(r"(groups|curves)\s*=", low) and p.suffix in (".cnf", ".conf") and "openssl" in name:
            if _groups_missing_pq(line):
                out.append(F("config", "medium", "OpenSSL config pins groups without post-quantum", p, f"`{line}`",
                             "Add X25519MLKEM768 at the front (OpenSSL 3.5+).", i))
        elif is_ssh and low.startswith("kexalgorithms"):
            if not re.search(r"mlkem768x25519-sha256|sntrup761x25519-sha512", low) or line.split()[1].startswith("-"):
                out.append(F("config", "medium", "SSH key exchange pinned to classical algorithms", p, f"`{line}`",
                             "Put mlkem768x25519-sha256 (OpenSSH 10+) or sntrup761x25519-sha512 (OpenSSH 9+) first.", i))
        elif is_ssh and low.startswith("hostkey ") and "ecdsa" in low:
            out.append(F("config", "info", "SSH host key on ECDSA (P-256 by default)", p, f"`{line}`",
                         "Prefer an Ed25519 host key; plan for post-quantum host keys when OpenSSH ships them.", i))
    return out


def _code(p: Path, text: str, budget: list[int]) -> list[dict]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:
            continue
        for rx, label in CODE_PATTERNS:
            if rx.search(line):
                out.append(F("code", "info", f"Code uses {label}", p, line.strip()[:200],
                             "List it in your crypto inventory; plan P-384 / post-quantum alternatives with the owners.", i))
                budget[0] -= 1
                break
        if len(out) >= 20 or budget[0] <= 0:
            break
    return out


def run(folders: list[str | Path], include_trust_store: bool = True, include_code: bool = True,
        max_files: int = 50000, ca_bundles=None) -> dict:
    store = rootstore.load(include_local=True, extra_bundles=ca_bundles)
    findings: list[dict] = []
    if include_trust_store:
        findings += trust_store(store)
    counts = {"files_seen": 0, "cert_files": 0, "certificates": 0, "keystores": 0, "private_keys": 0, "configs": 0,
              "code_files": 0, "skipped_large": 0, "unreadable": 0}
    budget = [5000]
    for folder in folders:
        root = Path(folder).expanduser()
        if not root.exists():
            findings.append(F("error", "info", "Folder not found", root, "Skipped."))
            continue
        walker = [(str(root.parent), [], [root.name])] if root.is_file() else os.walk(root)
        for dirpath, dirnames, filenames in walker:
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".cache")]
            for fn in filenames:
                if counts["files_seen"] >= max_files:
                    break
                p = Path(dirpath) / fn
                counts["files_seen"] += 1
                suf = p.suffix.lower()
                low = fn.lower()
                try:
                    if p.is_symlink() or not p.is_file():
                        continue
                    size = p.stat().st_size
                except OSError:
                    counts["unreadable"] += 1
                    continue
                try:
                    if suf in STORE_EXT:
                        counts["keystores"] += 1
                        findings.append(F("keystore", "info", "Keystore found (not opened)", p,
                                          "Keystores need a password, so CUTOVER lists them without opening them.",
                                          "Export the certificates to check them: keytool -list -rfc -keystore FILE  "
                                          "or  openssl pkcs12 -in FILE -nokeys -out certs.pem"))
                        continue
                    if size > MAX_TEXT:
                        counts["skipped_large"] += 1
                        continue
                    if suf in CERT_EXT or (suf == ".txt" and "cert" in low):
                        blob = p.read_bytes()
                        if b"PRIVATE KEY" in blob and b"CERTIFICATE" not in blob:
                            counts["private_keys"] += 1
                            continue
                        res = _cert_file(p, blob, store)
                        if res:
                            counts["cert_files"] += 1
                            counts["certificates"] += len(load_many(blob, "file"))
                            findings += res
                        continue
                    if suf in KEY_EXT:
                        counts["private_keys"] += 1  # counted, never read
                        continue
                    if low.endswith(".pub") and low.startswith("ssh_host_"):
                        head = p.read_text(errors="replace")[:40]
                        if head.startswith("ecdsa-sha2-nistp256"):
                            findings.append(F("ssh", "info", "SSH host key on P-256", p, head.split()[0],
                                              "Prefer Ed25519 host keys."))
                        continue
                    if CONF_NAMES.match(fn) or "sites-enabled" in dirpath or "conf.d" in dirpath:
                        text = p.read_text(errors="replace")
                        res = _config(p, text)
                        counts["configs"] += 1
                        findings += res
                        if suf in CODE_EXT and include_code and budget[0] > 0:
                            findings += _code(p, text, budget)
                        continue
                    if include_code and suf in CODE_EXT and budget[0] > 0:
                        text = p.read_text(errors="replace")
                        counts["code_files"] += 1
                        findings += _code(p, text, budget)
                except (OSError, UnicodeError):
                    counts["unreadable"] += 1
    if counts["files_seen"] >= max_files:
        findings.append(F("error", "info", f"Stopped after {max_files:,} files", ", ".join(str(f) for f in folders),
                          "The folder is bigger than the file limit, so part of it wasn't looked at.",
                          "Point CUTOVER at narrower folders (e.g. /etc/nginx, /etc/ssl, your repos) or raise --max-files."))
        counts["truncated"] = True
    order = assess.SEV_ORDER
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["category"], f["path"]))
    by_sev = {s: sum(1 for f in findings if f["severity"] == s) for s in order}
    return {"folders": [str(f) for f in folders], "counts": counts, "findings": findings, "by_severity": by_sev,
            "root_store": store.meta, "local_roots": store.counts.get("local", 0)}
