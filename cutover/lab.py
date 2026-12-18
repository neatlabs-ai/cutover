"""A throwaway TLS lab on 127.0.0.1, used by `cutover demo` and the test suite.

It mints its own CAs (nothing is installed anywhere, nothing touches the network) and starts small
TLS servers that each show one real-world situation: a chain that breaks on 15 March, a renewal
trap, a clean post-quantum site, a TLS 1.2-only box, a middlebox that drops big hellos, a WAF that
rejects post-quantum hellos, a server
sending a stray P-256 cross-certificate, an internal P-256 PKI, an incomplete chain, an expired
certificate, and SMTP with STARTTLS. Everything lives in memory/a temp folder and stops on close().
"""
from __future__ import annotations

import http.server
import os
import struct
import socket
import ssl
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .certs import Cert

NOW = datetime.now(timezone.utc)


def _key(kind: str):
    if kind == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "p384":
        return ec.generate_private_key(ec.SECP384R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=int(kind.replace("rsa", "") or 2048))


def _name(cn: str, org: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _hash_for(key):
    if isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.key_size >= 384:
        return hashes.SHA384()
    return hashes.SHA256()


class CA:
    def __init__(self, cn, org, kind, parent: "CA | None" = None, days=3650, key=None, aia_url=None):
        self.key = key or _key(kind)
        self.name = _name(cn, org)
        issuer_name = parent.name if parent else self.name
        issuer_key = parent.key if parent else self.key
        b = (x509.CertificateBuilder().subject_name(self.name).issuer_name(issuer_name)
             .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(NOW - timedelta(days=30)).not_valid_after(NOW + timedelta(days=days))
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
             .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False))
        if parent:
            b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(parent.key.public_key()), critical=False)
        if aia_url:
            b = b.add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
                x509.oid.AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier(aia_url))]), critical=False)
        self.cert = b.sign(issuer_key, _hash_for(issuer_key))

    def cross(self, other: "CA") -> x509.Certificate:
        """This CA's name and key, signed by another CA (a cross-certificate)."""
        return (x509.CertificateBuilder().subject_name(self.name).issuer_name(other.name)
                .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(NOW - timedelta(days=30)).not_valid_after(NOW + timedelta(days=1800))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(other.key.public_key()), critical=False)
                .sign(other.key, _hash_for(other.key)))

    def leaf(self, names, kind="p256", start=-10, days=200, aia_url=None):
        key = _key(kind)
        b = (x509.CertificateBuilder().subject_name(_name(names[0], "Lab Org")).issuer_name(self.name)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(NOW + timedelta(days=start)).not_valid_after(NOW + timedelta(days=start + days))
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False))
        if aia_url:
            b = b.add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
                x509.oid.AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier(aia_url))]), critical=False)
        return key, b.sign(self.key, _hash_for(self.key))


def _pem(c: x509.Certificate) -> bytes:
    return c.public_bytes(serialization.Encoding.PEM)


class _Server:
    def __init__(self, ctx: ssl.SSLContext, smtp: bool = False):
        self.ctx, self.smtp = ctx, smtp
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c: socket.socket):
        c.settimeout(5)
        try:
            if self.smtp:
                c.sendall(b"220 mail.lab.test ESMTP lab\r\n")
                f = c.makefile("rb")
                f.readline()
                c.sendall(b"250-mail.lab.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n")
                f.readline()
                c.sendall(b"220 2.0.0 Ready to start TLS\r\n")
            s = self.ctx.wrap_socket(c, server_side=True)
            s.close()
        except (OSError, ssl.SSLError, ValueError):
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass


class _Middlebox:
    """A 'firewall' that resets any connection whose first TLS record is bigger than `limit` bytes -
    the classic failure when a ClientHello no longer fits in one packet."""

    def __init__(self, backend_port: int, limit: int = 1200):
        self.backend, self.limit = backend_port, limit
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        c.settimeout(5)
        try:
            head = b""
            while len(head) < 5:
                chunk = c.recv(5 - len(head))
                if not chunk:
                    return
                head += chunk
            if head[0] == 0x16 and int.from_bytes(head[3:5], "big") > self.limit:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh" if os.name == "nt" else "ii", 1, 0))
                return  # close with RST
            b = socket.create_connection(("127.0.0.1", self.backend), timeout=5)
            b.sendall(head)

            def pump(src, dst):
                try:
                    while True:
                        d = src.recv(65536)
                        if not d:
                            break
                        dst.sendall(d)
                except OSError:
                    pass
                finally:
                    for s in (src, dst):
                        try:
                            s.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
            threading.Thread(target=pump, args=(b, c), daemon=True).start()
            pump(c, b)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class _PQRejector(_Middlebox):
    """A 'WAF' that answers any ClientHello offering X25519MLKEM768 with a handshake_failure alert
    instead of ignoring the unknown group - the other classic post-quantum breakage."""

    def _handle(self, c):
        c.settimeout(5)
        try:
            head = b""
            while len(head) < 5:
                chunk = c.recv(5 - len(head))
                if not chunk:
                    return
                head += chunk
            body = b""
            need = int.from_bytes(head[3:5], "big")
            while len(body) < need:
                chunk = c.recv(need - len(body))
                if not chunk:
                    return
                body += chunk
            if head[0] == 0x16 and b"\x11\xec" in body:
                c.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
                return
            b = socket.create_connection(("127.0.0.1", self.backend), timeout=5)
            b.sendall(head + body)

            def pump(src, dst):
                try:
                    while True:
                        d = src.recv(65536)
                        if not d:
                            break
                        dst.sendall(d)
                except OSError:
                    pass
                finally:
                    for x in (src, dst):
                        try:
                            x.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
            threading.Thread(target=pump, args=(b, c), daemon=True).start()
            pump(c, b)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass


class _AIAServer:
    def __init__(self, files: dict[str, bytes]):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = files.get(self.path)
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/pkix-cert")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


class Lab:
    """Start it, read .scope_text and .public_roots / .private_bundle, scan, then close()."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="cutover-lab-")
        d = Path(self.tmp.name)
        self.servers: list = []
        lines = ["# CUTOVER demo lab - every endpoint runs on this computer (127.0.0.1)"]

        root384 = CA("Lab Public Root R46", "Lab Trust Services", "p384", days=7000)
        root_rsa = CA("Lab Public Root R1", "Lab Trust Services", "rsa4096", days=7000)
        root256 = CA("Lab Public ECC Root E1", "Lab Trust Services", "p256", days=7000)
        int_p256 = CA("Lab ECC DV CA E7", "Lab Trust Services", "p256", parent=root384)
        int_p384 = CA("Lab ECC DV CA E9", "Lab Trust Services", "p384", parent=root384)
        int_rsa = CA("Lab RSA OV CA 2026", "Lab Trust Services", "rsa3072", parent=root_rsa)
        self.public_roots = [Cert.from_obj(c.cert, "anchor") for c in (root384, root_rsa, root256)]

        corp_root = CA("Corp Internal Root CA", "Example Corp", "p256", days=7000)
        corp_int = CA("Corp Issuing CA 01", "Example Corp", "p256", parent=corp_root)
        self.private_bundle = d / "corp-root.pem"
        self.private_bundle.write_bytes(_pem(corp_root.cert))

        aia = {}
        self.aia = _AIAServer(aia)
        self.servers.append(self.aia)

        def site(name, key, leaf, chain, *, pq=True, tls12_only=False, smtp=False):
            cf, kf = d / f"{name}.crt", d / f"{name}.key"
            cf.write_bytes(_pem(leaf) + b"".join(_pem(c) for c in chain))
            kf.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cf, kf)
            if tls12_only:
                ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            if not pq:
                try:
                    ctx.set_ecdh_curve("X25519")
                except ssl.SSLError:
                    # Python before 3.13 only takes EC curve names here; any classic group keeps the lab
                    # server classic-only, which is all this setting is for.
                    ctx.set_ecdh_curve("prime256v1")
            s = _Server(ctx, smtp=smtp)
            self.servers.append(s)
            return s

        def add(srv_port, sni, note, suffix=""):
            lines.append(f"127.0.0.1:{srv_port}{suffix} name={sni}    # {note}")

        k, c = int_p256.leaf(["shop.lab.test"], "rsa2048", days=200)
        add(site("shop", k, c, [int_p256.cert]).port, "shop.lab.test", "P-256 intermediate, valid past 15 Mar 2027")
        k, c = int_p256.leaf(["billing.lab.test"], "p256", days=60)
        add(site("billing", k, c, [int_p256.cert], pq=False).port, "billing.lab.test",
            "P-256 intermediate, expires before March: the renewal trap; no post-quantum")
        k, c = int_p384.leaf(["www.lab.test"], "p384", days=200)
        add(site("www", k, c, [int_p384.cert]).port, "www.lab.test", "clean P-384 chain + post-quantum")
        k, c = int_rsa.leaf(["legacy.lab.test"], "rsa2048", days=300)
        add(site("legacy", k, c, [int_rsa.cert], tls12_only=True).port, "legacy.lab.test", "TLS 1.2 only")
        k, c = int_p384.leaf(["api.lab.test"], "p384", days=200)
        backend = site("api", k, c, [int_p384.cert])
        mb = _Middlebox(backend.port)
        self.servers.append(mb)
        add(mb.port, "api.lab.test", "behind a 'firewall' that drops big hellos")
        cross_int = CA("Lab ECC DV CA E8", "Lab Trust Services", "p384", parent=root384)
        cross_cert = cross_int.cross(root256)
        k, c = cross_int.leaf(["portal.lab.test"], "p384", days=200)
        add(site("portal", k, c, [cross_cert, root256.cert, cross_int.cert]).port, "portal.lab.test",
            "sends a stray P-256 cross-certificate")
        k, c = corp_int.leaf(["intranet.corp.test"], "p256", days=365)
        add(site("intranet", k, c, [corp_int.cert]).port, "intranet.corp.test", "internal PKI on P-256")
        aia["/e9.cer"] = int_p384.cert.public_bytes(serialization.Encoding.DER)
        k, c = int_p384.leaf(["status.lab.test"], "p384", days=200,
                             aia_url=f"http://127.0.0.1:{self.aia.port}/e9.cer")
        add(site("status", k, c, []).port, "status.lab.test", "incomplete chain (missing intermediate)")
        k, c = int_p256.leaf(["vpn.lab.test"], "p256", start=-120, days=90)
        add(site("vpn", k, c, [int_p256.cert]).port, "vpn.lab.test", "expired certificate")
        k, c = int_rsa.leaf(["checkout.lab.test"], "rsa2048", days=300)
        waf = _PQRejector(site("checkout", k, c, [int_rsa.cert]).port)
        self.servers.append(waf)
        add(waf.port, "checkout.lab.test", "behind a 'WAF' that rejects post-quantum hellos")
        k, c = int_rsa.leaf(["mail.lab.test"], "rsa2048", days=300)
        add(site("mail", k, c, [int_rsa.cert], smtp=True).port, "mail.lab.test", "SMTP with STARTTLS", "/smtp")
        self.scope_text = "\n".join(lines) + "\n"
        # the lab's own servers can only speak post-quantum if this Python's OpenSSL is 3.5+.
        # (Scanning real servers doesn't depend on this: CUTOVER builds its post-quantum hellos itself.)
        self.pq_capable = ssl.OPENSSL_VERSION_INFO >= (3, 5)
        self.title = "Demo: built-in lab on this computer" + (
            "" if self.pq_capable else " (lab servers can't do post-quantum on this Python's OpenSSL)")

    def close(self):
        for s in self.servers:
            try:
                s.close()
            except Exception:  # noqa: BLE001
                pass
        self.tmp.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()
