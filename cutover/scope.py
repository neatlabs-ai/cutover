"""Scope: exactly which endpoints CUTOVER is allowed to touch.

One target per line. Blank lines and # comments are ignored.

    example.com                    -> port 443 (or --ports)
    portal.example.com:8443
    https://shop.example.com/path  -> shop.example.com:443
    10.20.0.5:443 name=intranet.corp.local   (IP target with the name to send as SNI)
    10.20.0.0/28                   -> every address in the range, on --ports
    mail.example.com:25            -> SMTP STARTTLS is used automatically on 25/587
    ldap.corp.local:389/ldap       -> force a STARTTLS protocol (smtp imap pop3 ftp ldap postgres)
    [2001:db8::10]:443
"""
from __future__ import annotations

import ipaddress
import re
import urllib.parse
from dataclasses import dataclass

from .tlsprobe import STARTTLS_PORTS

STARTTLS_NAMES = {"smtp", "imap", "pop3", "ftp", "ldap", "postgres", "tls", "none"}
DEFAULT_MAX = 1024
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*\.?$")


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    sni: str | None
    starttls: str | None
    label: str

    @property
    def key(self) -> str:
        return f"{self.host}|{self.port}|{self.sni or ''}|{self.starttls or ''}"


class ScopeError(ValueError):
    pass


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _split_hostport(tok: str) -> tuple[str, int | None]:
    if tok.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", tok)
        if not m:
            raise ScopeError(f"can't read IPv6 target {_short(tok)!r}; use [addr]:port")
        return m.group(1), int(m.group(2)) if m.group(2) else None
    if tok.count(":") > 1:  # bare IPv6
        return tok, None
    if ":" in tok:
        h, p = tok.rsplit(":", 1)
        if not p.isdigit():
            raise ScopeError(f"port in {_short(tok)!r} isn't a number")
        return h, int(p)
    return tok, None


def _short(v: str) -> str:
    return v if len(v) <= 60 else v[:57] + "..."


def _idna(host: str) -> str:
    """bücher.example -> xn--bcher-kva.example (what goes in DNS and SNI)."""
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"{_short(host)!r} isn't a valid international domain name") from exc


def parse(text: str, ports: list[int] | None = None, max_endpoints: int = DEFAULT_MAX) -> tuple[list[Endpoint], list[str]]:
    ports = ports or [443]
    bad_ports = [p for p in ports if not 0 < p < 65536]
    if bad_ports:
        raise ScopeError(f"port {bad_ports[0]} is out of range (1-65535)")
    out: dict[str, Endpoint] = {}
    notes: list[str] = []
    lines: list[tuple[int, str]] = []
    for n, raw in enumerate(text.replace("\ufeff", "").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        # several targets on a line ("a.com b.com, c.com:8443"), e.g. pasted lists or CSV rows
        parts = line.replace(",", " ").split()
        is_opt = [("=" in p and not p.lower().startswith(("http://", "https://"))) for p in parts]
        targets = [p for p, o in zip(parts, is_opt) if not o]
        opts = [p for p, o in zip(parts, is_opt) if o]
        if not targets:
            raise ScopeError(f"line {n}: no target before {_short(opts[0])!r}")
        if opts and len(targets) > 1:
            raise ScopeError(f"line {n}: name=<hostname> only works with one target on the line")
        lines += [(n, " ".join([t] + opts)) for t in targets]
    for n, line in lines:
        parts = line.split()
        tok, opts = parts[0], parts[1:]
        sni_override = None
        for o in opts:
            if o.lower().startswith(("name=", "sni=")):
                sni_override = _idna(o.split("=", 1)[1].strip().rstrip(".")).lower()
                if not HOST_RE.match(sni_override) or _is_ip(sni_override):
                    raise ScopeError(f"line {n}: name={_short(sni_override)} must be a hostname")
            else:
                raise ScopeError(f"line {n}: don't understand {_short(o)!r} (only name=<hostname> is supported)")
        starttls = None
        if "/" in tok and not tok.lower().startswith(("http://", "https://")):
            base, _, proto = tok.rpartition("/")
            if proto.lower() in STARTTLS_NAMES:
                tok, starttls = base, proto.lower()
        if tok.lower().startswith(("http://", "https://")):
            u = urllib.parse.urlsplit(tok)
            if not u.hostname:
                raise ScopeError(f"line {n}: no host in {tok!r}")
            host = u.hostname
            try:
                explicit = u.port
            except ValueError as exc:
                raise ScopeError(f"line {n}: bad port in {_short(tok)!r}") from exc
            # an http:// URL still means "check the site's HTTPS", unless a port is given
            port_list = [explicit or 443]
        elif "/" in tok:
            try:
                net = ipaddress.ip_network(tok, strict=False)
            except ValueError as exc:
                raise ScopeError(f"line {n}: {_short(tok)!r} is not a valid network range") from exc
            if net.num_addresses > max_endpoints:
                raise ScopeError(f"line {n}: {tok} is {net.num_addresses} addresses; the limit is {max_endpoints} "
                                 "endpoints (raise it with --max-endpoints if you own the whole range)")
            hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
            for ip in hosts:
                for p in ports:
                    _add(out, str(ip), p, sni_override, starttls, f"{ip}:{p}", max_endpoints)
            notes.append(f"{tok} expanded to {len(hosts)} addresses")
            continue
        else:
            host, p = _split_hostport(tok)
            port_list = [p] if p is not None else ports
        host = host.strip().rstrip(".")
        if not _is_ip(host):
            host = _idna(host)
        if host.isdigit():
            raise ScopeError(f"line {n}: {host!r} looks like a port on its own; write it as host:{host}")
        if not (_is_ip(host) or HOST_RE.match(host)):
            raise ScopeError(f"line {n}: {_short(host)!r} doesn't look like a hostname or IP address")
        for p in port_list:
            if not 0 < p < 65536:
                raise ScopeError(f"line {n}: port {p} is out of range (1-65535)")
            _add(out, host, p, sni_override, starttls, f"{host}:{p}", max_endpoints)
    return list(out.values()), notes


def _add(out, host, port, sni_override, starttls, label, max_endpoints):
    if starttls in ("tls", "none"):
        starttls = None
    elif starttls is None:
        starttls = STARTTLS_PORTS.get(port)
    sni = sni_override or (None if _is_ip(host) else host.lower())
    if sni_override:
        label += f" ({sni_override})"
    if starttls:
        label += f" [{starttls}]"
    ep = Endpoint(host=host.lower() if not _is_ip(host) else host, port=port, sni=sni, starttls=starttls, label=label)
    out.setdefault(ep.key, ep)
    if len(out) > max_endpoints:
        raise ScopeError(f"scope is over {max_endpoints} endpoints; split it up or raise --max-endpoints")
