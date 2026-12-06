"""Hand-built TLS ClientHellos.

We only ever send a ClientHello and read the server's reply in the clear (ServerHello /
HelloRetryRequest, and for TLS 1.2 the Certificate and ServerKeyExchange messages). We never
finish a handshake, never send application data, and never try anything an ordinary browser
wouldn't. That's enough to learn which key-exchange groups a server accepts, and whether
something in the network path chokes on the bigger post-quantum hello.
"""
from __future__ import annotations

import os
import socket
import struct
import time
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

GROUPS = {
    0x001D: "X25519", 0x0017: "secp256r1 (P-256)", 0x0018: "secp384r1 (P-384)", 0x0019: "secp521r1 (P-521)",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072",
    0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00 (obsolete)",
}
PQ_GROUPS = {0x11EC, 0x11EB, 0x11ED, 0x0200, 0x0201, 0x0202, 0x6399}
VERSIONS = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0", 0x0300: "SSL 3.0"}
ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
          42: "bad_certificate", 47: "illegal_parameter", 50: "decode_error", 51: "decrypt_error",
          70: "protocol_version", 71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback",
          109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name",
          116: "certificate_required", 120: "no_application_protocol"}
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167BBB8C5E079E09E2C8A8339C")

TLS13_SUITES = [0x1301, 0x1302, 0x1303]
TLS12_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014,
                0x009C, 0x009D, 0x002F, 0x0035]
SIG_ALGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0808, 0x0603, 0x0203, 0x0201]
Q = 3329


def _mlkem_ek(k: int) -> bytes:
    """A well-formed ML-KEM encapsulation key (every coefficient < q), so FIPS 203 input checks pass.
    We never decapsulate: we only need the server to accept the share and answer."""
    out = bytearray()
    rnd = os.urandom(k * 256 * 2)
    coeffs = [int.from_bytes(rnd[i:i + 2], "little") % Q for i in range(0, len(rnd), 2)]
    for i in range(0, len(coeffs), 2):
        a, b = coeffs[i], coeffs[i + 1]
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4])
    return bytes(out) + os.urandom(32)


def _x25519() -> bytes:
    return x25519.X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _ecdh(curve) -> bytes:
    return ec.generate_private_key(curve).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def key_share(group: int) -> bytes:
    if group == 0x001D:
        return _x25519()
    if group == 0x0017:
        return _ecdh(ec.SECP256R1())
    if group == 0x0018:
        return _ecdh(ec.SECP384R1())
    if group == 0x0019:
        return _ecdh(ec.SECP521R1())
    if group == 0x11EC:
        return _mlkem_ek(3) + _x25519()
    if group == 0x11EB:
        return _ecdh(ec.SECP256R1()) + _mlkem_ek(3)
    if group == 0x11ED:
        return _ecdh(ec.SECP384R1()) + _mlkem_ek(4)
    if group == 0x0200:
        return _mlkem_ek(2)
    if group == 0x0201:
        return _mlkem_ek(3)
    if group == 0x0202:
        return _mlkem_ek(4)
    if group == 0x6399:
        return _x25519() + _mlkem_ek(3)
    raise ValueError(f"no key share builder for group {group:#06x}")


def _u8(b: bytes) -> bytes:
    return struct.pack("!B", len(b)) + b


def _u16(b: bytes) -> bytes:
    return struct.pack("!H", len(b)) + b


def _ext(t: int, body: bytes) -> bytes:
    return struct.pack("!H", t) + _u16(body)


def client_hello(sni: str | None, groups: list[int], shares: list[int], versions: list[int],
                 pad_to: int = 0) -> bytes:
    suites = list(TLS13_SUITES) if 0x0304 in versions else []
    if any(v <= 0x0303 for v in versions):
        suites += TLS12_SUITES
    exts = b""
    if sni:
        host = sni.encode("idna") if not sni.isascii() else sni.encode()
        exts += _ext(0x0000, _u16(b"\x00" + _u16(host)))
    exts += _ext(0x0017, b"") + _ext(0xFF01, b"\x00")
    exts += _ext(0x000A, _u16(b"".join(struct.pack("!H", g) for g in groups)))
    exts += _ext(0x000B, _u8(b"\x00"))
    exts += _ext(0x000D, _u16(b"".join(struct.pack("!H", s) for s in SIG_ALGS)))
    exts += _ext(0x002B, _u8(b"".join(struct.pack("!H", v) for v in versions)))
    if 0x0304 in versions:
        exts += _ext(0x002D, _u8(b"\x01"))
        ks = b"".join(struct.pack("!H", g) + _u16(key_share(g)) for g in shares)
        exts += _ext(0x0033, _u16(ks))
    legacy = 0x0303
    body = (struct.pack("!H", legacy) + os.urandom(32) + _u8(os.urandom(32))
            + _u16(b"".join(struct.pack("!H", s) for s in suites)) + _u8(b"\x00"))
    if pad_to:
        current = len(body) + 2 + len(exts) + 4 + 4  # + ext header + handshake hdr + record hdr
        need = pad_to - current - 4
        if need > 0:
            exts += _ext(0x0015, b"\x00" * need)
    body += _u16(exts)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + _u16(hs)


@dataclass
class ProbeResult:
    name: str
    outcome: str = "error"  # server_hello | hrr | alert | closed | reset | timeout | refused | garbage | error
    version: str | None = None
    group: str | None = None
    group_id: int | None = None
    cipher: int | None = None
    alert: str | None = None
    error: str | None = None
    ms: int | None = None
    hello_bytes: int = 0
    certs: list[bytes] = field(default_factory=list)  # TLS 1.2 only (plaintext)

    @property
    def answered(self) -> bool:
        return self.outcome in ("server_hello", "hrr", "alert")

    def as_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k != "certs"}
        d["cert_count"] = len(self.certs)
        return d


class _Reader:
    def __init__(self, sock: socket.socket, deadline: float):
        self.sock, self.deadline, self.buf = sock, deadline, b""

    def need(self, n: int) -> bytes:
        while len(self.buf) < n:
            left = self.deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout("read deadline")
            self.sock.settimeout(left)
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def _parse_exts(data: bytes) -> dict[int, bytes]:
    out, i = {}, 0
    while i + 4 <= len(data):
        t, ln = struct.unpack("!HH", data[i:i + 4])
        out[t] = data[i + 4:i + 4 + ln]
        i += 4 + ln
    return out


def run_probe(sock: socket.socket, name: str, hello: bytes, timeout: float = 6.0,
              want_certs: bool = False) -> ProbeResult:
    r = ProbeResult(name=name, hello_bytes=len(hello))
    t0 = time.monotonic()
    rd = _Reader(sock, t0 + timeout)
    hs = b""
    try:
        sock.sendall(hello)
        sh_done = False
        while True:
            hdr = rd.need(5)
            ctype, ln = hdr[0], struct.unpack("!H", hdr[3:5])[0]
            if ctype not in (20, 21, 22, 23) or ln > 18432:
                r.outcome = "garbage"
                r.error = "reply is not TLS (is this port speaking TLS, or does it need STARTTLS?)"
                break
            frag = rd.need(ln)
            if ctype == 21:
                r.outcome = "alert" if not sh_done else r.outcome
                r.alert = ALERTS.get(frag[1], f"alert {frag[1]}") if len(frag) > 1 else "alert"
                break
            if ctype != 22:
                if sh_done:
                    break  # e.g. TLS 1.3 ChangeCipherSpec / encrypted data: we're done
                continue
            hs += frag
            # consume complete handshake messages
            while len(hs) >= 4:
                mtype = hs[0]
                mlen = int.from_bytes(hs[1:4], "big")
                if len(hs) < 4 + mlen:
                    break
                msg, hs = hs[4:4 + mlen], hs[4 + mlen:]
                if mtype == 2 and not sh_done:
                    _parse_server_hello(msg, r)
                    sh_done = True
                    if r.version != "TLS 1.2" or not want_certs or r.outcome == "hrr":
                        r.ms = int((time.monotonic() - t0) * 1000)
                        return r
                elif mtype == 11 and sh_done:
                    r.certs = _parse_cert_list(msg)
                elif mtype == 12 and sh_done and len(msg) >= 3 and msg[0] == 3:
                    gid = struct.unpack("!H", msg[1:3])[0]
                    r.group_id, r.group = gid, GROUPS.get(gid, f"group {gid:#06x}")
                elif mtype == 14 and sh_done:  # ServerHelloDone
                    r.ms = int((time.monotonic() - t0) * 1000)
                    return r
            if len(hs) > 262144:
                if r.outcome == "error":
                    r.outcome, r.error = "garbage", "server sent an oversized handshake message"
                break
    except (socket.timeout, TimeoutError):
        if r.outcome == "error":
            r.outcome = "timeout"
    except EOFError:
        if r.outcome == "error":
            r.outcome = "closed"
    except ConnectionResetError:
        if r.outcome == "error":
            r.outcome = "reset"
    except OSError as exc:
        if r.outcome == "error":
            r.error = type(exc).__name__ + ": " + str(exc)[:160]
    except (ValueError, IndexError, struct.error) as exc:
        r.outcome, r.error = "garbage", f"could not parse reply ({type(exc).__name__})"
    r.ms = int((time.monotonic() - t0) * 1000)
    return r


def _parse_server_hello(msg: bytes, r: ProbeResult) -> None:
    legacy = struct.unpack("!H", msg[0:2])[0]
    rnd = msg[2:34]
    sid_len = msg[34]
    i = 35 + sid_len
    r.cipher = struct.unpack("!H", msg[i:i + 2])[0]
    i += 3
    exts = _parse_exts(msg[i + 2:i + 2 + struct.unpack("!H", msg[i:i + 2])[0]]) if len(msg) > i + 2 else {}
    ver = struct.unpack("!H", exts[0x002B][:2])[0] if 0x002B in exts and len(exts[0x002B]) >= 2 else legacy
    r.version = VERSIONS.get(ver, f"{ver:#06x}")
    r.outcome = "hrr" if rnd == HRR_RANDOM else "server_hello"
    ks = exts.get(0x0033)
    if ks and len(ks) >= 2:
        gid = struct.unpack("!H", ks[:2])[0]
        r.group_id, r.group = gid, GROUPS.get(gid, f"group {gid:#06x}")


def _parse_cert_list(msg: bytes) -> list[bytes]:
    total = int.from_bytes(msg[0:3], "big")
    i, out = 3, []
    while i + 3 <= 3 + total and len(out) < 12:
        ln = int.from_bytes(msg[i:i + 3], "big")
        out.append(msg[i + 3:i + 3 + ln])
        i += 3 + ln
    return out


# ------------------------------------------------------------------ connecting (+ STARTTLS)

STARTTLS_PORTS = {25: "smtp", 587: "smtp", 143: "imap", 110: "pop3", 389: "ldap", 5432: "postgres", 21: "ftp"}
LDAP_STARTTLS = bytes.fromhex("301d02010177188016312e332e362e312e342e312e313436362e3230303337")


def _readline(sock: socket.socket, deadline: float) -> bytes:
    buf = b""
    while not buf.endswith(b"\n"):
        left = deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("starttls")
        sock.settimeout(left)
        ch = sock.recv(1)
        if not ch:
            raise EOFError("closed during STARTTLS")
        buf += ch
        if len(buf) > 4096:
            break
    return buf


def _smtp_reply(sock, deadline) -> bytes:
    while True:
        line = _readline(sock, deadline)
        if len(line) < 4 or line[3:4] != b"-":
            return line


def connect(host: str, port: int, starttls: str | None = None, timeout: float = 6.0,
            family_hint: str | None = None) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=timeout)
    if not starttls:
        return sock
    deadline = time.monotonic() + timeout
    try:
        if starttls == "smtp":
            if not _smtp_reply(sock, deadline).startswith(b"220"):
                raise ConnectionError("SMTP server did not greet with 220")
            sock.sendall(b"EHLO cutover.invalid\r\n")
            _smtp_reply(sock, deadline)
            sock.sendall(b"STARTTLS\r\n")
            if not _smtp_reply(sock, deadline).startswith(b"220"):
                raise ConnectionError("SMTP server refused STARTTLS")
        elif starttls == "imap":
            _readline(sock, deadline)
            sock.sendall(b"c1 STARTTLS\r\n")
            while True:
                line = _readline(sock, deadline)
                if line.startswith(b"c1 "):
                    if b" OK" not in line[:8].upper() and not line.upper().startswith(b"C1 OK"):
                        raise ConnectionError("IMAP server refused STARTTLS")
                    break
        elif starttls == "pop3":
            _readline(sock, deadline)
            sock.sendall(b"STLS\r\n")
            if not _readline(sock, deadline).startswith(b"+OK"):
                raise ConnectionError("POP3 server refused STLS")
        elif starttls == "ftp":
            _smtp_reply(sock, deadline)
            sock.sendall(b"AUTH TLS\r\n")
            if not _smtp_reply(sock, deadline).startswith(b"234"):
                raise ConnectionError("FTP server refused AUTH TLS")
        elif starttls == "postgres":
            sock.sendall(struct.pack("!II", 8, 80877103))
            sock.settimeout(timeout)
            if sock.recv(1) != b"S":
                raise ConnectionError("PostgreSQL server does not offer TLS")
        elif starttls == "ldap":
            sock.sendall(LDAP_STARTTLS)
            sock.settimeout(timeout)
            resp = sock.recv(4096)
            # ExtendedResponse: ... resultCode ENUMERATED 0 == success
            if b"\x0a\x01\x00" not in resp[:20]:
                raise ConnectionError("LDAP server refused StartTLS")
        else:
            raise ValueError(f"unknown STARTTLS protocol {starttls!r}")
    except Exception:
        sock.close()
        raise
    return sock


def probe(host: str, port: int, sni: str | None, name: str, groups: list[int], shares: list[int],
          versions: list[int], starttls: str | None = None, timeout: float = 6.0,
          pad_to: int = 0, want_certs: bool = False) -> ProbeResult:
    hello = client_hello(sni, groups, shares, versions, pad_to=pad_to)
    t0 = time.monotonic()
    try:
        sock = connect(host, port, starttls, timeout)
    except (socket.timeout, TimeoutError):
        return ProbeResult(name=name, outcome="timeout", error="connect timed out", hello_bytes=len(hello),
                           ms=int((time.monotonic() - t0) * 1000))
    except ConnectionRefusedError:
        return ProbeResult(name=name, outcome="refused", error="connection refused", hello_bytes=len(hello))
    except (OSError, ConnectionError, EOFError, ValueError) as exc:
        return ProbeResult(name=name, outcome="error", error=f"{type(exc).__name__}: {str(exc)[:160]}",
                           hello_bytes=len(hello))
    try:
        return run_probe(sock, name, hello, timeout, want_certs=want_certs)
    finally:
        try:
            sock.close()
        except OSError:
            pass


# The probe set. Sizes are what makes "browser" different from "classic": ~1.8 KB vs ~0.3 KB.
V13_12 = [0x0304, 0x0303]
PROBES = {
    "classic": dict(groups=[0x001D, 0x0017, 0x0018], shares=[0x001D], versions=V13_12),
    "browser": dict(groups=[0x11EC, 0x001D, 0x0017, 0x0018], shares=[0x11EC, 0x001D], versions=V13_12),
    "pq_only": dict(groups=[0x11EC], shares=[0x11EC], versions=[0x0304]),
    "kyber_draft": dict(groups=[0x6399], shares=[0x6399], versions=[0x0304]),
    "cnsa": dict(groups=[0x11ED, 0x0202], shares=[0x11ED, 0x0202], versions=[0x0304]),
    "tls12": dict(groups=[0x001D, 0x0017, 0x0018], shares=[], versions=[0x0303]),
}
