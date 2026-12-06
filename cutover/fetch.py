"""Getting the certificate chain a server presents, plus AIA "chasing" for missing intermediates."""
from __future__ import annotations

import ipaddress
import socket
import ssl
import threading
import urllib.parse
import urllib.request
import warnings

from . import tlsprobe
from .certs import Cert, load_many

AIA_MAX = 65536
try:
    from _ssl import ENCODING_DER as _ENC_DER  # 3.13+
except ImportError:  # pragma: no cover
    _ENC_DER = 2


def stdlib_chain(host: str, port: int, sni: str | None, starttls: str | None, timeout: float,
                 curve: str | None) -> tuple[list[bytes], dict]:
    """Python 3.13+: complete a real handshake (no verification) and read the presented chain."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1  # see what the server offers, even if it's old
    except (ValueError, AttributeError):
        pass
    if curve:
        ctx.set_ecdh_curve(curve)
    sock = tlsprobe.connect(host, port, starttls, timeout)
    try:
        with ctx.wrap_socket(sock, server_hostname=sni or None, do_handshake_on_connect=False) as s:
            s.settimeout(timeout)
            s.do_handshake()
            chain = []
            if hasattr(s, "get_unverified_chain"):
                for c in s.get_unverified_chain() or []:
                    chain.append(c.public_bytes(_ENC_DER) if hasattr(c, "public_bytes") else c)
            if not chain:
                leaf = s.getpeercert(binary_form=True)
                chain = [leaf] if leaf else []
            info = {"version": s.version(), "cipher": (s.cipher() or [None])[0], "via": "stdlib"}
            group = getattr(s, "group", None)
            if callable(group):
                try:
                    info["group"] = group()
                except Exception:  # noqa: BLE001
                    pass
            return chain, info
    finally:
        try:
            sock.close()
        except OSError:
            pass


def presented_chain(host: str, port: int, sni: str | None, starttls: str | None, timeout: float,
                    classic: tlsprobe.ProbeResult | None, quick: bool = False) -> tuple[list[bytes], dict]:
    """Best available way to read the presented chain. Returns (der_list, info).
    quick=True: the hand-built hellos got nothing TLS-shaped back, so make one short attempt only."""
    errors = []
    full_chain_api = hasattr(ssl.SSLSocket, "get_unverified_chain")
    if quick:
        try:
            chain, info = stdlib_chain(host, port, sni, starttls, min(timeout, 4.0), None)
            info["via"] = info.get("via", "stdlib") if full_chain_api else "stdlib-leaf-only"
            return chain, info
        except (OSError, ssl.SSLError, ConnectionError, EOFError, ValueError) as exc:
            return [], {"via": "none", "errors": [f"{type(exc).__name__}: {str(exc)[:120]}"]}
    if full_chain_api:
        # small, near-universal hello first (P-256 ECDHE), then OpenSSL defaults (P-384-only servers)
        for curve in ("prime256v1", None):
            try:
                return stdlib_chain(host, port, sni, starttls, timeout, curve)
            except (OSError, ssl.SSLError, ConnectionError, EOFError, ValueError) as exc:
                errors.append(f"{type(exc).__name__}: {str(exc)[:120]}")
    # TLS 1.2 sends certificates in the clear: read them straight off the wire
    if classic and classic.certs:
        return classic.certs, {"version": classic.version, "via": "tls12-wire"}
    r = tlsprobe.probe(host, port, sni, "tls12", starttls=starttls, timeout=timeout, want_certs=True,
                       **tlsprobe.PROBES["tls12"])
    if r.certs:
        return r.certs, {"version": r.version, "via": "tls12-wire"}
    if not full_chain_api:
        try:  # leaf only; path building + AIA fills in the rest
            chain, info = stdlib_chain(host, port, sni, starttls, timeout, None)
            info["via"] = "stdlib-leaf-only"
            return chain, info
        except (OSError, ssl.SSLError, ConnectionError, EOFError, ValueError) as exc:
            errors.append(f"{type(exc).__name__}: {str(exc)[:120]}")
    return [], {"via": "none", "errors": errors[-3:]}


# ------------------------------------------------------------------ AIA

_BLOCK_NETS = [ipaddress.ip_network(n) for n in
               ("169.254.0.0/16", "127.0.0.0/8", "::1/128", "fe80::/10", "fd00:ec2::/32", "100.100.100.200/32")]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # a redirect could point somewhere we refused; don't follow
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


class AIAFetcher:
    """Fetch issuer certificates from caIssuers URLs. Cached, size-capped, and refuses
    link-local/metadata/loopback addresses so a hostile certificate can't steer requests there."""

    def __init__(self, enabled: bool = True, timeout: float = 5.0, max_fetches: int = 200,
                 allow_loopback: bool = False):
        self.enabled, self.timeout, self.max = enabled, timeout, max_fetches
        self.allow_loopback = allow_loopback  # only the built-in demo lab sets this
        self.cache: dict[str, list[Cert]] = {}
        self.lock = threading.Lock()
        self.count = 0
        self.log: list[dict] = []

    def _allowed(self, url: str) -> tuple[bool, str]:
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            return False, "not an http(s) URL"
        try:
            infos = socket.getaddrinfo(u.hostname, u.port or (443 if u.scheme == "https" else 80),
                                       type=socket.SOCK_STREAM)
        except OSError:
            return False, "name does not resolve"
        for info in infos:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
            if self.allow_loopback and ip.is_loopback:
                continue
            if any(ip in n for n in _BLOCK_NETS):
                return False, f"refused: {ip} is loopback/link-local/metadata"
        return True, ""

    def get(self, url: str) -> list[Cert]:
        if not self.enabled:
            return []
        with self.lock:
            if url in self.cache:
                return self.cache[url]
            if self.count >= self.max:
                return []
            self.count += 1
        ok, why = self._allowed(url)
        certs: list[Cert] = []
        status = why
        if ok:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "cutover-aia/0.1"})
                with _OPENER.open(req, timeout=self.timeout) as resp:  # scheme + address checked; no redirects
                    body = resp.read(AIA_MAX + 1)
                if len(body) > AIA_MAX:
                    status = "too large"
                else:
                    certs = load_many(body, "aia")
                    status = f"{len(certs)} cert(s)"
            except Exception as exc:  # noqa: BLE001
                status = type(exc).__name__
        with self.lock:
            self.cache[url] = certs
            self.log.append({"url": url, "result": status})
        return certs
