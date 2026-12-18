# Changelog

## 0.1.2 (2026-12-18)

- **`cutover demo` and the test suite work on Python 3.10 to 3.12.** The built-in lab asked for the X25519 group in a way that Python before 3.13 rejects ("unknown group"), so the demo and most tests failed there, on every OS. The lab now falls back to a classic curve those versions accept. Real scans were never affected: CUTOVER builds its own TLS hellos.

## 0.1.1 (2026-12-18)

Fixes from a real-world sweep of 2,636 endpoints (every federal .gov domain and its www name).

- **Windows: one unreadable certificate in the local store no longer fails every endpoint.** Some Windows trust stores hold a certificate whose key uses explicit EC curve parameters, which the cryptography library can't read. CUTOVER now skips such certificates when it loads the local store, instead of reporting every target as "Error". (Workaround on 0.1.0: `--no-local-roots`.)
- **Share-safe copies are fast at scale.** Redaction now looks up each hostname- and IP-shaped token instead of building one pattern from every name, so a large scan whose certificates list tens of thousands of names redacts in seconds instead of hanging.
- **Full reports are written first.** If the share-safe copy ever fails, the full reports are already saved and the scan is not lost.
- Packaging: SPDX license expression in `pyproject.toml`, so installs no longer print setuptools license deprecation warnings.

## 0.1.0 (2026-12-06)

First public release.

- **Scan**: chain reading (incl. STARTTLS for SMTP, IMAP, POP3, LDAP, PostgreSQL, FTP), browser-style path building against the bundled Chrome Root Store (v45), local and supplied roots, AIA completion
- **15 March 2027 verdicts**: breaks, renewal trap, stray P-256 CA served, internal P-256, TLS interception detected, plus certificate hygiene checks
- **Post-quantum**: X25519MLKEM768 support/preference, path breakage with size-vs-group diagnosis, ML-KEM-1024 (CNSA 2.0), obsolete Kyber draft
- **Discover** (crt.sh), **Inventory** (trust store, certificate files, nginx/Apache/HAProxy/OpenSSL/SSH configs, SSH host keys, code), **Egress check**, **Diff**, offline **chain** check
- Dated plan and CA/vendor letters
- Reports: HTML, PDF, Word, Excel, CycloneDX 1.6 CBOM, Markdown, CSV, JSON, letters; share-safe copies (TLP:GREEN)
- Loopback web app with a one-time access key; built-in demo lab (11 situations, incl. a WAF that rejects post-quantum hellos)
- Certificates view: findings rolled up per certificate (the actual unit of work); `--all-ips` for DNS/load-balancer pools
- Hardened against hostile servers (silent, dripping, flooding, garbage, alert-only, giant/looping chains, AIA abuse) and hostile certificate text in every export; fast share-safe redaction for thousands of endpoints
