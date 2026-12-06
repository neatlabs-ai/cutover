<p align="center"><img src="docs/img/overview.png" alt="CUTOVER report overview: verdict, countdown to 15 March 2027, findings tiles and grades" width="900"></p>

# CUTOVER

**Find what breaks when Chrome and Edge stop trusting P-256 certificate authorities on 15 March 2027, and how ready your TLS is for post-quantum key exchange.**

On 3 December 2026 the Chrome Security Team said that from **15 March 2027** Chrome will stop trusting certificate authority keys that use **ECDSA P-256**. Microsoft set the same date for Edge, and that includes apps built on WebView2. If any CA certificate in a site's chain (root, intermediate or cross-certificate) has a P-256 key, visitors get a full-page warning instead of the site. About a quarter of the certificates Chrome trusts today chain through one of these CAs.

The public internet will mostly be fine. Big CDNs already moved, and most browser traffic already uses hybrid post-quantum key exchange. The harder part is **your own stuff**: the portals, VPN and SSO pages, APIs, load balancers, mail servers, internal PKI and appliances that nobody has looked at in years.

CUTOVER finds that stuff. It's free and open source (MIT), and it runs entirely on your computer.

```text
$ cutover scan -f scope.txt --share-safe --formats html,pdf,xlsx,cbom

  F  shop.example.com:443                         Breaks on 15 Mar 2027
  D  billing.example.com:443                      Renewal will break
  D  api.example.com:443                          Post-quantum handshake broken in path
  C  portal.example.com:443                       Serves a P-256 CA cert
  C  10.20.0.5:443 (intranet.corp.local)          Internal chain on P-256
  A  www.example.com:443                          Chain clean · PQ ready

  1 break on 15 Mar 2027   1 renewal trap   2 P-256 served/internal   40% post-quantum   1 PQ path broken
  100 days to 15 March 2027 (00:00 UTC).
```

## What it tells you

| Question | How CUTOVER answers it |
|---|---|
| **Will this site break on 15 March?** | It reads the chain the server sends, then rebuilds every path to a trust anchor the way a browser does (issuer names, key identifiers and real signature checks, downloading missing intermediates like Chrome does). If **every** path to a Chrome Root Store root goes through a P-256 CA key, the site breaks. |
| **Is it fine today but about to break?** | A 90-day certificate issued from a P-256 CA on or after **15 December 2026** is still valid on 15 March. CUTOVER flags these **renewal traps** so you can change the renewal before it happens. |
| **Am I sending a stray P-256 certificate?** | Servers that send an old P-256 cross-certificate may get by in Chrome, which builds its own path. Apps, scripts and devices use exactly what the server sends, so CUTOVER flags it. |
| **What about our internal CA?** | Load your internal root with `--ca-bundle` and CUTOVER checks that hierarchy too. Google hasn't said whether privately installed roots are exempt, so internal P-256 chains are flagged for planning. |
| **Is something intercepting TLS?** | If a public site comes back signed by a root only your machine trusts (TLS inspection, a proxy or security software), CUTOVER says so. It doesn't report the inspection box's certificate as if it were the real server's. |
| **Do we have post-quantum key exchange?** | Hand-built TLS hellos test whether each server accepts **X25519MLKEM768**, prefers it, also accepts **ML-KEM-1024** (CNSA 2.0), or only speaks the obsolete Kyber draft. |
| **Does something in the network break it?** | CUTOVER compares a classic hello, a browser-size post-quantum hello, and a classic hello **padded to the same size**. That separates "the server doesn't support it" from "a firewall, IPS or TLS-inspection box drops big hellos" and "a WAF rejects the new group outright" (which can stop current browsers connecting at all). |
| **How much work is it, really?** | Findings roll up into **certificates**, because one wildcard can sit on forty hosts. The Certificates tab and the Excel "To replace" sheet are your work list. |
| **Is one node in the pool stale?** | `--all-ips` (or the web option) checks every address a name resolves to, so one forgotten server behind DNS round-robin or a load balancer can't hide. |
| **Who do we call, and what do we ask?** | Findings are grouped by CA. You get ready-to-send questions for each CA, plus letters to network and hosting vendors when they're needed. |
| **What's the plan?** | A dated plan: stop P-256 renewals now, replace by 31 January, verify by 1 March, then post-quantum work through 2027. |

## Get it running (2 minutes)

You need **Python 3.10+**.

**Windows:** unzip the release, then in PowerShell, from that folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

That creates a private environment in the folder (no admin, nothing system-wide) and puts a **CUTOVER** shortcut on your desktop.

**macOS / Linux:**

```bash
./install.sh            # or:  pip install .
```

Step-by-step: [docs/QUICKSTART.md](docs/QUICKSTART.md).

**Then try the demo.** It's safe and offline:

```bash
cutover demo --open
```

The demo starts eleven small TLS servers on `127.0.0.1`, each showing one real situation (a chain that breaks in March, a renewal trap, a firewall that drops post-quantum hellos, an internal P-256 PKI, SMTP STARTTLS…). It scans them, writes every report format and opens the HTML report.

## Use it

### The web app (recommended)

```bash
cutover serve
```

The web app opens in your browser on this computer only. It has **Scan**, **Discover** (find forgotten hostnames in Certificate Transparency), **Inventory** (look inside servers and code) and **Egress check** (can post-quantum TLS get out of this network?), plus built-in help.

### The command line

```bash
cutover example.com portal.example.com:8443 --open   # 'scan' is the default command
cutover scan -f scope.txt -o reports --formats all --share-safe
cutover discover example.com -o scope.txt          # names from Certificate Transparency (crt.sh)
cutover chain fullchain.pem --host www.example.com  # offline: check a certificate file
cutover inventory /etc/nginx /etc/ssl /etc/ssh ~/src/my-service
cutover egress                                      # does PQ get out? is TLS intercepted?
cutover diff december.json february.json            # what got fixed, what regressed
cutover roots                                       # the bundled Chrome Root Store and its P-256 roots
```

**Scope file**: one target per line, or several separated by spaces or commas (pasted lists and CSV rows work). International names are converted automatically. The web app checks the scope as you type and tells you how many endpoints it found.

```text
example.com                              # port 443 (or --ports)
portal.example.com:8443
https://shop.example.com/cart            # URLs are fine
10.20.0.5:443 name=intranet.corp.local   # IP + the certificate name to ask for (SNI)
10.20.1.0/28                             # small ranges (capped at 1,024 endpoints by default)
mail.example.com:25                      # SMTP STARTTLS; also 587, IMAP 143, POP3 110, LDAP 389, PostgreSQL 5432, FTP 21
ldap.corp.local:389/ldap                 # force a STARTTLS protocol (or /tls for plain TLS)
```

**In CI or on a schedule:** `--fail-on high` exits with code 2 when anything high or critical shows up, and `cutover diff` exits 2 on regressions. Run it weekly and you'll catch the renewal that quietly lands back on a P-256 chain. See [docs/AUTOMATION.md](docs/AUTOMATION.md).

## Reports

Every scan exports to:

| Format | For |
|---|---|
| **HTML** | The interactive report: verdict, countdown, endpoints with chain diagrams and handshake tests, plan, CA letters. Works offline and has a locked-down CSP. |
| **PDF** | A printable briefing for leadership or a change board. |
| **Word** | An editable report you can add notes to. |
| **Excel** | Endpoints, findings, certificates, handshakes, the plan (with a status column) and CA asks on separate sheets. |
| **CycloneDX CBOM** | A cryptographic bill of materials (CycloneDX 1.6, schema-validated). Import it into Dependency-Track or attach it to a federal PQC inventory. |
| **Markdown / CSV / JSON** | For tickets, SIEM imports and `cutover diff`. |
| **CA & vendor letters** | Ready-to-send questions, one per CA or vendor. |

Add `--share-safe` (or use the **Share-safe** view in the app) to get copies where your hostnames, IPs and internal CA names are replaced with stable aliases (TLP:GREEN). Public CA names stay, because those are what you'll talk to your CA about.

<p align="center"><img src="docs/img/endpoint.png" alt="Endpoint detail: findings with fixes, certificate path with the P-256 CA highlighted, handshake tests" width="900"></p>

## Safe by design

- **It only touches what you list.** Scanning requires a scope you write. Nothing is discovered and scanned automatically. Ranges are capped, and scans over 50 endpoints ask first. The web app requires an "I own these systems or have permission to test them" confirmation.
- **It behaves like a browser.** It makes about six short connections per endpoint, eight endpoints at a time, with pauses between. The post-quantum tests send a ClientHello and read only the server's unencrypted reply. They never complete the handshake, log in or send attack traffic.
- **It never touches private keys.** Inventory counts key files without reading them and lists keystores without opening them.
- **It stays local.** The web app listens on `127.0.0.1` only and uses a one-time access key, CSRF and Host checks, and a hash-pinned CSP. Results live in memory. There's no telemetry and no update checks. The only third parties CUTOVER ever contacts are your CAs' published certificate links (to complete chains, the same as browsers; `--no-aia` turns this off) and crt.sh, only if you use Discover.
- **Exports are hardened.** Server-supplied text is treated as hostile. It's escaped in every format, rendered with `textContent`, and stored as text (not formulas) in spreadsheets.

More in [SECURITY.md](SECURITY.md) and [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md).

## "Where should we be today?"

| When | Where you should be |
|---|---|
| **Now, before 15 Dec 2026** | Know every public chain you serve. Stop renewals that land on a P-256 CA. Ask your CA for its non-P-256 chain (P-384 or RSA) in writing. |
| **By 31 Jan 2027** | Every chain that breaks has been replaced and serves its full chain, with no stray P-256 cross-certificates. |
| **By 1 Mar 2027** | Re-scan and diff against your baseline. Test key sites and WebView2 apps in current Chrome and Edge. Brief the help desk. |
| **Through 2027** | X25519MLKEM768 on every TLS 1.3 endpoint. Fix devices that break big hellos. Plan internal PKI on P-384. Keep a CBOM current. |

Does your certificate provider support **ML-DSA**? That's useful today where you control both ends (mTLS, service-to-service). For public sites, browsers are heading to Merkle Tree Certificates for post-quantum authentication. The post-quantum piece you can turn on for everyone today is key exchange.

## Limits (honest ones)

- Results reflect the network path you ran from. Load balancers, CDNs and inspection devices change what you see, so scan from inside and outside.
- Whether the March rule covers privately installed roots hasn't been stated. CUTOVER treats internal P-256 chains as "plan for it", not "breaks".
- CUTOVER bundles the Chrome Root Store (`cutover roots` shows the version). Update CUTOVER to pick up root-store changes.
- Chrome may build around a stray P-256 cross-certificate; CUTOVER says when a clean path exists.
- It's a point-in-time check, not a guarantee. Re-run it, and diff the results.

## Background

- [Chrome will stop trusting P-256 CAs: 64 CAs signed 27.5% of November's certificates (ctlogs.dev)](https://ctlogs.dev/blog/post-quantum-tls-certificates)
- [Is P-256 broken? (postquantum.com)](https://postquantum.com/post-quantum/is-p256-broken/)
- [Cloudflare: post-quantum across products](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/)
- [tldr.fail: what breaks when TLS ClientHellos get bigger](https://tldr.fail/)
- [Chrome Root Store (Chromium source)](https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/)

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). If you think a verdict is wrong, open a **Wrong verdict** issue with the output of `cutover chain <file> --json`. Certificates are public, so that's safe to share.

MIT licence. Built by [NEATLABS](https://neatlabs.ai). CUTOVER is a free community tool and comes with no warranty; it's a readiness aid, not a guarantee.
