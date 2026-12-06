"""Build every certification path from the server's certificate to a trust anchor, the way a
browser's path builder would: by issuer name, key identifiers and a real signature check."""
from __future__ import annotations

from dataclasses import dataclass, field

from .certs import Cert
from .fetch import AIAFetcher
from .rootstore import Anchor, RootStore

MAX_DEPTH = 10
MAX_PATHS = 8
MAX_AIA_PER_ENDPOINT = 6


@dataclass
class CertPath:
    certs: list[Cert]
    anchor: Anchor | None = None
    used_aia: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def store(self) -> str:
        return self.anchor.store if self.anchor else "none"

    @property
    def ca_certs(self) -> list[Cert]:
        return self.certs[1:]

    @property
    def p256_cas(self) -> list[Cert]:
        return [c for c in self.ca_certs if c.is_p256]

    def ids(self) -> tuple[str, ...]:
        return tuple(c.sha256 for c in self.certs)


def _ident(c: Cert) -> str:
    return c.spki_sha256 + c.subject_der.hex()


def _issues(issuer: Cert, child: Cert) -> bool:
    if issuer.subject_der != child.issuer_der:
        return False
    if child.aki and issuer.ski and child.aki != issuer.ski:
        return False
    ok = child.signed_by(issuer)
    return ok is not False  # None = algorithm we can't check: fall back on name + key id


def build(leaf: Cert, presented: list[Cert], store: RootStore, aia: AIAFetcher | None) -> list[CertPath]:
    pool: list[Cert] = list(presented) + list(store.intermediates)
    paths: list[CertPath] = []
    seen: set[tuple] = set()
    state = {"aia": False, "fetches": 0}

    def record(p: CertPath):
        if p.ids() not in seen and len(paths) < MAX_PATHS:
            seen.add(p.ids())
            paths.append(p)

    def extend(chain: list[Cert], used_aia: bool, depth: int):
        if len(paths) >= MAX_PATHS:
            return
        cur = chain[-1]
        a = store.anchor_for(cur)
        if a is not None and len(chain) > 1:
            # a CA certificate that *is* a trust anchor (same name + key): stop here, like browsers do
            record(CertPath(chain[:-1] + [a.cert], a, used_aia))
            return
        if a is not None and len(chain) == 1:
            record(CertPath([cur], a, used_aia, ["the server certificate is itself a trusted root"]))
            return
        if depth >= MAX_DEPTH:
            record(CertPath(list(chain), None, used_aia, ["path too long"]))
            return
        found = False
        for anc in store.candidates(cur.issuer_der):
            if _issues(anc.cert, cur):
                record(CertPath(chain + [anc.cert], anc, used_aia))
                found = True
        idents = {_ident(c) for c in chain}
        nexts = [c for c in pool if _ident(c) not in idents and _issues(c, cur)]
        if not nexts and not found and aia is not None and cur.aia_issuers and not cur.self_issued:
            for url in cur.aia_issuers[:2]:
                if state["fetches"] >= MAX_AIA_PER_ENDPOINT:
                    break
                state["fetches"] += 1
                for c in aia.get(url):
                    if _ident(c) not in idents and _issues(c, cur):
                        nexts.append(c)
                        if all(_ident(c) != _ident(p) for p in pool):
                            pool.append(c)
            if nexts:
                used_aia = True
                state["aia"] = True
        uniq: dict[str, Cert] = {}
        for c in nexts:
            uniq.setdefault(_ident(c) + c.sha256, c)
        for c in uniq.values():
            found = True
            extend(chain + [c], used_aia, depth + 1)
        if not found:
            note = "self-signed certificate that nothing here trusts" if cur.self_issued else \
                "could not find the issuer of the last certificate"
            record(CertPath(list(chain), None, used_aia, [note]))

    extend([leaf], False, 0)
    # anchored paths first, then shortest
    # anchored first, Chrome first, then paths without P-256 CA keys (what Chrome will use after March), then shortest
    paths.sort(key=lambda p: (p.anchor is None, {"chrome": 0, "extra": 1, "local": 2}.get(p.store, 3),
                              bool(p.p256_cas), len(p.certs)))
    return paths
