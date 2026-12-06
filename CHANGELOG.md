# Changelog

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
