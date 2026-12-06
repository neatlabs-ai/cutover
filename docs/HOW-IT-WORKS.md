# How CUTOVER works

## The rule it checks

From **15 March 2027, 00:00 UTC**, Chrome 164+ rejects a TLS server certificate that chains to a Chrome Root Store root if **any CA certificate in that chain** (root, intermediate or cross-certificate) has an **ECDSA P-256** key. Edge set the same date, including WebView2. Server (leaf) keys are not affected by this rule.

## Per endpoint

1. **Resolve** the name and connect (with STARTTLS where the port calls for it: SMTP, IMAP, POP3, LDAP, PostgreSQL, FTP).
2. **Handshake tests.** These are hand-built ClientHellos. Only the server's first, unencrypted reply is read, and the connection is then closed.
   | Test | Hello | Why |
   |---|---|---|
   | classic | X25519 / P-256 / P-384, ~250 B | Baseline: does the endpoint speak TLS at all, and which version? (TLS 1.2 certificates are read here, in the clear.) |
   | browser | X25519MLKEM768 + X25519 key shares, ~1.5 KB | What current Chrome, Edge and Firefox send. Which group does the server pick? |
   | padded | classic, padded to the browser size | Run only if *browser* failed. It tells a size problem (middlebox, MTU) from a group problem. |
   | pq_only | only X25519MLKEM768 | Does the server support post-quantum at all, even if it doesn't prefer it? |
   | kyber_draft | only the obsolete X25519Kyber768Draft00 | Stuck on the pre-standard draft? |
   | cnsa | SecP384r1MLKEM1024 + MLKEM1024 | ML-KEM-1024 support, for CNSA 2.0 profiles |

   These hellos are built byte by byte, so the results **don't depend on your local OpenSSL version**: a laptop with OpenSSL 3.0 tests post-quantum support just as well.

   The ML-KEM encapsulation keys CUTOVER sends are well-formed (every coefficient is below q, so FIPS 203 input checks pass). Servers really do encapsulate against them; CUTOVER just never reads past the ServerHello.
3. **Read the presented chain.** On Python 3.13+ it uses a normal (unverified) handshake with a small, near-universal hello. On older Pythons it reads TLS 1.2 certificates off the wire, or falls back to the leaf plus AIA.
4. **Build paths** from the server certificate to trust anchors, by issuer name, authority/subject key identifiers and a **real signature check**. If an intermediate is missing, it's downloaded from the certificate's AIA *caIssuers* URL (cached, 64 KB cap, no redirects, never to loopback, link-local or cloud-metadata addresses). The anchors are:
   - the **Chrome Root Store**, bundled from Chromium source (`cutover roots`)
   - roots **this computer** trusts that Chrome doesn't (enterprise, internal, inspection)
   - roots **you supply** with `--ca-bundle`
5. **Decide.**
   - Every Chrome-anchored path crosses a P-256 CA key, and the certificate is valid on 15 March → **DL-BREAK**
   - Same, but the certificate expires first → **DL-RENEW** (the renewal is the problem)
   - A clean Chrome path exists, but the server sends a P-256 CA certificate → **DL-SERVED**
   - Anchored in a local or supplied root, with P-256 CA keys → **DL-PRIVATE**
   - Public address, anchored only in a local root → **CHAIN-INTERCEPTED** (results describe the inspection device)
   - Plus hygiene checks (expired, name mismatch, incomplete chain, weak keys, SHA-1) and the post-quantum verdicts. All codes are listed in [FINDINGS.md](FINDINGS.md).
6. **Grade** A-F (see the web app's Help page) and build the plan and CA/vendor letters.

## What it doesn't do

- It doesn't complete the post-quantum test handshakes or send application data.
- It doesn't log in, fuzz or send exploit payloads.
- It doesn't read private keys or open keystores.
- It doesn't phone home.

## Known limits

- Google hasn't said whether privately installed roots are exempt, so internal P-256 chains are flagged for planning.
- Results depend on where you scan from. Some services return different chains to different clients (SNI, ALPN, client hello shape); CUTOVER uses no ALPN.
- The Chrome Root Store changes over time; update CUTOVER for new versions.
