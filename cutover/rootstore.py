"""Trust anchors.

- chrome: the Chrome Root Store, bundled from Chromium's source (what the 15 March 2027 rule applies to).
- local:  roots this computer trusts that Chrome's store does not have (enterprise/private CAs,
          TLS-inspection CAs, OS-only roots). Read-only; optional.
- extra:  roots you hand CUTOVER (--ca-bundle), e.g. your internal PKI exported to a PEM file.
"""
from __future__ import annotations

import json
import os
import platform
import ssl
import subprocess
from collections import defaultdict
from importlib import resources
from pathlib import Path

from .certs import Cert, load_many


def usable(cert: Cert) -> bool:
    """False for a certificate whose public key this cryptography build can't read (for example an EC key
    with explicit curve parameters, which some old Windows store entries have). Such a cert can't anchor
    or extend a path anyway, and touching its key later would fail every endpoint, so it is skipped."""
    try:
        cert.obj.public_key()
        cert.spki_sha256  # noqa: B018 - forces the same parse that path building does
        return True
    except Exception:  # noqa: BLE001
        return False


class Anchor:
    __slots__ = ("cert", "store", "label")

    def __init__(self, cert: Cert, store: str, label: str = ""):
        self.cert, self.store, self.label = cert, store, label


class RootStore:
    def __init__(self):
        self.by_subject: dict[bytes, list[Anchor]] = defaultdict(list)
        self.by_spki: dict[str, Anchor] = {}
        self.meta: dict = {}
        self.intermediates: list[Cert] = []  # e.g. Windows "CA" store, for path building only
        self.counts: dict[str, int] = defaultdict(int)

    def add(self, cert: Cert, store: str, label: str = "") -> bool:
        if not usable(cert):
            return False
        spki = cert.spki_sha256 + "|" + cert.subject_der.hex()
        if spki in self.by_spki:
            return False
        a = Anchor(cert, store, label)
        self.by_spki[spki] = a
        self.by_subject[cert.subject_der].append(a)
        self.counts[store] += 1
        return True

    def anchor_for(self, cert: Cert) -> Anchor | None:
        return self.by_spki.get(cert.spki_sha256 + "|" + cert.subject_der.hex())

    def candidates(self, issuer_der: bytes) -> list[Anchor]:
        return self.by_subject.get(issuer_der, [])

    def p256_roots(self, store: str = "chrome") -> list[dict]:
        return [{"cn": a.cert.describe()["cn"], "sha256": a.cert.sha256}
                for a in self.by_spki.values() if a.store == store and a.cert.is_p256]


def load(include_local: bool = True, extra_bundles: list[Path] | None = None,
         demo_public: list[Cert] | None = None) -> RootStore:
    rs = RootStore()
    pem = resources.files("cutover.data").joinpath("chrome_root_store.pem").read_bytes()
    for c in load_many(pem, "anchor"):
        rs.add(c, "chrome")
    rs.meta = json.loads(resources.files("cutover.data").joinpath("chrome_root_store.json").read_text())
    for c in demo_public or []:
        rs.add(c, "chrome", "lab root (demo only)")
    for b in extra_bundles or []:
        for c in load_many(Path(b).read_bytes(), "anchor"):
            rs.add(c, "extra", Path(b).name)
    if include_local:
        roots, inters = system_certs()
        for c in roots:
            rs.add(c, "local")
        rs.intermediates = inters
    return rs


def system_certs() -> tuple[list[Cert], list[Cert]]:
    """Read this computer's trusted roots (and Windows intermediate store). Never writes anything."""
    roots: list[Cert] = []
    inters: list[Cert] = []
    system = platform.system()
    try:
        if system == "Windows":
            for store, bucket in (("ROOT", roots), ("CA", inters)):
                try:
                    for der, enc, _trust in ssl.enum_certificates(store):  # type: ignore[attr-defined]
                        if enc == "x509_asn":
                            try:
                                bucket.append(Cert.from_der(der, "store"))
                            except Exception:  # noqa: BLE001
                                pass
                except (OSError, PermissionError):
                    continue
        elif system == "Darwin":
            for kc in ("/System/Library/Keychains/SystemRootCertificates.keychain",
                       "/Library/Keychains/System.keychain"):
                if os.path.exists(kc):
                    try:
                        out = subprocess.run(["security", "find-certificate", "-a", "-p", kc],
                                             capture_output=True, timeout=20, check=False).stdout
                        roots.extend(load_many(out, "store"))
                    except (OSError, subprocess.SubprocessError):
                        pass
        else:
            paths = ssl.get_default_verify_paths()
            candidates = [paths.cafile, "/etc/ssl/certs/ca-certificates.crt",
                          "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"]
            for p in candidates:
                if p and os.path.isfile(p):
                    roots.extend(load_many(Path(p).read_bytes(), "store"))
                    break
    except Exception:  # noqa: BLE001 - trust store reading is best effort
        pass
    skipped = sum(not usable(c) for c in roots + inters)
    if skipped:
        system_certs.skipped = skipped  # type: ignore[attr-defined]
    return [c for c in roots if usable(c)], [c for c in inters if usable(c)]
