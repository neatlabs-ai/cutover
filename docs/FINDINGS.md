# Findings reference

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| DL-BREAK | critical | Every path to a Chrome root crosses a P-256 CA key, and the certificate is valid on 15 Mar 2027. Chrome/Edge show a full-page warning that day. | Replace it with a certificate from a non-P-256 chain (P-384 or RSA) and install the full chain. |
| DL-RENEW | high | Same chain problem, but the certificate expires before 15 Mar. Its renewal will break if it comes from the same CA. | Change the CA, chain or ACME settings before the next renewal. |
| DL-SERVED | medium | A clean Chrome path exists, but the server sends a P-256 CA certificate (often an old cross-cert). | Serve the clean chain; apps and devices use exactly what you send. |
| DL-PRIVATE | medium | Internal chain (local or `--ca-bundle` root) with P-256 CA keys. | Plan a P-384 hierarchy; test current Chrome/Edge and WebView2 apps. |
| CHAIN-INTERCEPTED | medium | A public address answered with a certificate re-signed by a local-only root. | Re-scan from a network without inspection; ask the inspection vendor about P-256. |
| CHAIN-UNTRUSTED | medium | No path to any root CUTOVER knows. | Supply your internal root with `--ca-bundle`, or fix the chain. |
| CHAIN-EXTRA | low | The server sends certificates that aren't part of any path. | Trim the bundle to the leaf and its real intermediates. |
| CHAIN-INCOMPLETE | medium | The chain only completes by downloading a missing intermediate. | Install the full chain. |
| CHAIN-NONE | high | No certificate could be read. | Check the port and protocol (STARTTLS?). |
| CERT-EXPIRED / CERT-NOTYET / CERT-SOON | critical / high / medium | Validity problems. | Renew, onto a non-P-256 chain. |
| CERT-NAME | medium | The name tested isn't on the certificate. | Add `name=<host>` in scope, or fix the certificate. |
| KEY-WEAK / SIG-SHA1 | high | RSA under 2048 bits, or a SHA-1 signature. | Reissue. |
| KEY-LEAF-P256 | info | Your server key is P-256. It's not affected by the March rule. | Move to P-384 or RSA-3072 at a planned renewal. |
| CA-RSA2048 | info | An RSA-2048 CA key in the path. | Prefer stronger CA keys when you next change. |
| PQ-OK | good | X25519MLKEM768 is chosen with a browser-like hello. | — |
| PQ-NOTPREF | low | Post-quantum is supported but not preferred. | Put X25519MLKEM768 first in the group list. |
| PQ-NONE | medium | No X25519MLKEM768 (notes if only the obsolete Kyber draft is spoken). | Upgrade the TLS stack (OpenSSL 3.5+, Go 1.24+, BoringSSL) or the LB/CDN policy. |
| PQ-NOTLS13 | high | No TLS 1.3, so post-quantum key exchange is impossible. | Enable TLS 1.3. |
| PQ-PATH | high | The classic hello works but the browser-size post-quantum hello fails. The padded test says whether it's the size or the group. | Find and update the firewall, IPS, inspection box or LB. |
| PQ-REJECT | high | The server (or a WAF/LB in front of it) answers the browser hello with an alert instead of ignoring the unknown group. Current browsers may fail to connect. | Update the server or device; unknown groups must be ignored. |
| TLS-REFUSED | medium | Every hello got an alert, so nothing could be tested (often the wrong SNI name, or a locked-down legacy box). | Check `name=` and the service on that port. |
| PQ-CNSA | good | ML-KEM-1024 group accepted. | — |
| PQ-SLOW | low | The post-quantum handshake is much slower than classic. | Check preferred groups (HelloRetryRequest round-trips). |

Inventory findings (configs, trust store, certificate files, keystores, SSH, code) carry plain-language titles and fixes in the report itself.
