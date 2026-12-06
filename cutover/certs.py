"""Certificate helpers: parse once, describe consistently, never touch private keys."""
from __future__ import annotations

import hashlib
import re
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID, NameOID

from . import DEADLINE

warnings.filterwarnings("ignore", message=".*serial number.*")

CURVE_LABEL = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


def now() -> datetime:
    return datetime.now(timezone.utc)


def _dt(c: x509.Certificate, attr: str) -> datetime:
    v = getattr(c, attr + "_utc", None)
    if v is None:  # cryptography < 42
        v = getattr(c, attr).replace(tzinfo=timezone.utc)
    return v


def key_info(pub) -> dict:
    if isinstance(pub, ec.EllipticCurvePublicKey):
        curve = pub.curve.name
        return {"alg": "ECDSA", "curve": curve, "bits": pub.curve.key_size,
                "label": "ECDSA " + CURVE_LABEL.get(curve, curve)}
    if isinstance(pub, rsa.RSAPublicKey):
        return {"alg": "RSA", "curve": None, "bits": pub.key_size, "label": f"RSA-{pub.key_size}"}
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return {"alg": "Ed25519", "curve": "ed25519", "bits": 256, "label": "Ed25519"}
    if isinstance(pub, ed448.Ed448PublicKey):
        return {"alg": "Ed448", "curve": "ed448", "bits": 448, "label": "Ed448"}
    if isinstance(pub, dsa.DSAPublicKey):
        return {"alg": "DSA", "curve": None, "bits": pub.key_size, "label": f"DSA-{pub.key_size}"}
    name = type(pub).__name__.replace("PublicKey", "")
    return {"alg": name, "curve": None, "bits": None, "label": name}


def _cn(name: x509.Name) -> str:
    try:
        v = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        if v:
            return str(v[0].value)
        o = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        if o:
            return str(o[0].value)
    except Exception:  # noqa: BLE001 - malformed names must not kill a scan
        pass
    try:
        return name.rfc4514_string()
    except Exception:  # noqa: BLE001
        return "(unreadable name)"


def _org(name: x509.Name) -> str:
    try:
        o = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        return str(o[0].value) if o else ""
    except Exception:  # noqa: BLE001
        return ""


@dataclass
class Cert:
    der: bytes
    obj: x509.Certificate = field(repr=False)
    source: str = "presented"  # presented | aia | anchor | file | store

    @classmethod
    def from_der(cls, der: bytes, source: str = "presented") -> "Cert":
        return cls(der=der, obj=x509.load_der_x509_certificate(der), source=source)

    @classmethod
    def from_obj(cls, obj: x509.Certificate, source: str) -> "Cert":
        return cls(der=obj.public_bytes(serialization.Encoding.DER), obj=obj, source=source)

    # ---- identity
    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.der).hexdigest()

    @property
    def spki_sha256(self) -> str:
        spki = self.obj.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)
        return hashlib.sha256(spki).hexdigest()

    @property
    def subject_der(self) -> bytes:
        return self.obj.subject.public_bytes()

    @property
    def issuer_der(self) -> bytes:
        return self.obj.issuer.public_bytes()

    def _ext(self, oid):
        try:
            return self.obj.extensions.get_extension_for_oid(oid).value
        except (x509.ExtensionNotFound, ValueError):
            return None
        except Exception:  # noqa: BLE001 - unparseable extension
            return None

    @property
    def ski(self) -> bytes | None:
        v = self._ext(ExtensionOID.SUBJECT_KEY_IDENTIFIER)
        return v.digest if v is not None else None

    @property
    def aki(self) -> bytes | None:
        v = self._ext(ExtensionOID.AUTHORITY_KEY_IDENTIFIER)
        return v.key_identifier if v is not None else None

    @property
    def is_ca(self) -> bool:
        v = self._ext(ExtensionOID.BASIC_CONSTRAINTS)
        return bool(v and v.ca)

    @property
    def self_issued(self) -> bool:
        return self.subject_der == self.issuer_der

    @property
    def key(self) -> dict:
        try:
            return key_info(self.obj.public_key())
        except Exception:  # noqa: BLE001
            return {"alg": "unknown", "curve": None, "bits": None, "label": "unknown"}

    @property
    def is_p256(self) -> bool:
        return self.key.get("curve") == "secp256r1"

    @property
    def not_before(self) -> datetime:
        return _dt(self.obj, "not_valid_before")

    @property
    def not_after(self) -> datetime:
        return _dt(self.obj, "not_valid_after")

    @property
    def sans(self) -> list[str]:
        v = self._ext(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        if v is None:
            return []
        out = [str(x) for x in v.get_values_for_type(x509.DNSName)]
        out += [str(x) for x in v.get_values_for_type(x509.IPAddress)]
        return out

    @property
    def aia_issuers(self) -> list[str]:
        v = self._ext(ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
        if v is None:
            return []
        return [d.access_location.value for d in v
                if d.access_method == AuthorityInformationAccessOID.CA_ISSUERS
                and isinstance(d.access_location, x509.UniformResourceIdentifier)]

    @property
    def sig_alg(self) -> str:
        try:
            oid = self.obj.signature_algorithm_oid
            return getattr(oid, "_name", None) or oid.dotted_string
        except Exception:  # noqa: BLE001
            return "unknown"

    def signed_by(self, issuer: "Cert") -> bool | None:
        """True/False if we could check the signature; None if the algorithm isn't checkable."""
        try:
            self.obj.verify_directly_issued_by(issuer.obj)
            return True
        except (ValueError, TypeError):
            return False
        except Exception as exc:  # noqa: BLE001 - InvalidSignature or UnsupportedAlgorithm
            name = type(exc).__name__
            if name == "InvalidSignature":
                return False
            return None

    def describe(self, role: str = "") -> dict:
        na = self.not_after
        return {
            "role": role, "source": self.source,
            "subject": _safe(lambda: self.obj.subject.rfc4514_string()),
            "issuer": _safe(lambda: self.obj.issuer.rfc4514_string()),
            "cn": _cn(self.obj.subject), "issuer_cn": _cn(self.obj.issuer), "org": _org(self.obj.subject),
            "issuer_org": _org(self.obj.issuer),
            "serial": format(self.obj.serial_number, "x") if self.obj.serial_number >= 0 else "negative",
            "sha256": self.sha256, "spki_sha256": self.spki_sha256,
            "not_before": self.not_before.isoformat(), "not_after": na.isoformat(),
            "days_left": (na - now()).days, "valid_on_deadline": self.not_before <= DEADLINE <= na,
            "key": self.key, "sig_alg": self.sig_alg, "is_ca": self.is_ca, "self_issued": self.self_issued,
            "p256": self.is_p256, "sans": self.sans[:50], "san_count": len(self.sans),
            "aia_issuers": self.aia_issuers[:4],
        }


def _safe(fn):
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return "(unreadable)"


PEM_RE = re.compile(rb"-----BEGIN (?:TRUSTED )?CERTIFICATE-----(.+?)-----END (?:TRUSTED )?CERTIFICATE-----", re.S)


def load_many(blob: bytes, source: str) -> list[Cert]:
    """Read every certificate in a PEM bundle, a DER file, or a PKCS#7 bundle. Private keys are ignored."""
    out: list[Cert] = []
    if b"-----BEGIN" in blob:
        for m in PEM_RE.finditer(blob):
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    obj = x509.load_pem_x509_certificate(m.group(0).replace(b"TRUSTED ", b""))
                out.append(Cert.from_obj(obj, source))
            except Exception:  # noqa: BLE001
                continue
        if not out and b"PKCS7" in blob:
            try:
                from cryptography.hazmat.primitives.serialization import pkcs7
                out = [Cert.from_obj(o, source) for o in pkcs7.load_pem_pkcs7_certificates(blob)]
            except Exception:  # noqa: BLE001
                pass
        return out
    try:
        return [Cert.from_der(blob, source)]
    except Exception:  # noqa: BLE001
        pass
    try:
        from cryptography.hazmat.primitives.serialization import pkcs7
        return [Cert.from_obj(o, source) for o in pkcs7.load_der_pkcs7_certificates(blob)]
    except Exception:  # noqa: BLE001
        return []


def hostname_matches(cert: Cert, host: str) -> bool:
    host = host.lower().rstrip(".")
    names = cert.sans or [_cn(cert.obj.subject)]
    for n in names:
        n = n.lower().rstrip(".")
        if n == host:
            return True
        if n.startswith("*.") and "." in host:
            if host.split(".", 1)[1] == n[2:] and not host.split(".", 1)[0] == "":
                return True
    return False
