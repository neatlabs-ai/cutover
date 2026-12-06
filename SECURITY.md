# Security policy

CUTOVER connects to servers you name and processes certificates and replies those servers control, so we treat its own security seriously.

## Reporting a vulnerability

Please **don't open a public issue**. Use GitHub's private reporting: **Security tab → Report a vulnerability**. Include steps to reproduce and `cutover --version`. We aim to acknowledge within 3 business days.

## What counts

- Server-controlled data (certificates, names, replies) executing as code or markup in a report or the web UI
- The web UI being reachable from another host, or usable without the access key
- CUTOVER connecting somewhere you didn't ask it to (outside your scope, your CAs' AIA links, or crt.sh for Discover)
- Share-safe exports leaking hostnames, addresses or internal CA names
- Reading private key material
- Crashes or resource exhaustion from crafted server replies or files that bypass the caps

## Design commitments

- Scans touch only your scope; ranges are capped; large scopes need confirmation
- Browser-like probes only: no completed post-quantum test handshakes, no logins, no exploits
- AIA downloads: http(s) only, 64 KB cap, no redirects, never loopback, link-local or cloud-metadata addresses; `--no-aia` disables them
- Loopback-only web UI with an access key, CSRF and Host checks; hash-pinned CSP with no `unsafe-inline`
- Exports escape server-supplied text; spreadsheet cells that look like formulas are stored as text
- No telemetry or update checks; small, well-known dependencies watched by Dependabot; CI runs tests and `pip-audit`
