"""CycloneDX 1.6 cryptographic bill of materials (CBOM) from a scan.

One component per algorithm, certificate, public key and TLS endpoint, linked by bom-refs, with
CUTOVER's verdicts as properties. Feed it to Dependency-Track or any CycloneDX-aware tool."""
from __future__ import annotations

import uuid

from . import __version__

SIG_OIDS = {"ecdsa-with-SHA256": "1.2.840.10045.4.3.2", "ecdsa-with-SHA384": "1.2.840.10045.4.3.3",
            "ecdsa-with-SHA512": "1.2.840.10045.4.3.4", "sha256WithRSAEncryption": "1.2.840.113549.1.1.11",
            "sha384WithRSAEncryption": "1.2.840.113549.1.1.12", "sha512WithRSAEncryption": "1.2.840.113549.1.1.13",
            "sha1WithRSAEncryption": "1.2.840.113549.1.1.5", "ed25519": "1.3.101.112", "rsassaPss": "1.2.840.113549.1.1.10"}
KEX = {"X25519MLKEM768": ("kem", 3, 128), "SecP256r1MLKEM768": ("kem", 3, 128), "SecP384r1MLKEM1024": ("kem", 5, 192),
       "MLKEM768": ("kem", 3, 192), "MLKEM1024": ("kem", 5, 256), "X25519": ("key-agree", 0, 128),
       "secp256r1 (P-256)": ("key-agree", 0, 128), "secp384r1 (P-384)": ("key-agree", 0, 192),
       "secp521r1 (P-521)": ("key-agree", 0, 256)}


def _ref(kind: str, val: str) -> str:
    return f"{kind}:{val}".replace(" ", "-").replace("(", "").replace(")", "")


def build(report: dict) -> dict:
    comps: dict[str, dict] = {}
    deps: dict[str, set] = {}

    def algo_for_key(key: dict) -> str:
        if key["alg"] == "ECDSA":
            label = key["label"].replace("ECDSA ", "")
            ref = _ref("algo", f"ecdsa-{label}")
            curve = key.get("curve")
            comps.setdefault(ref, {"type": "cryptographic-asset", "bom-ref": ref, "name": key["label"],
                                   "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                                       "primitive": "signature", "parameterSetIdentifier": str(key.get("bits") or ""),
                                       "curve": curve, "cryptoFunctions": ["sign", "verify"],
                                       "classicalSecurityLevel": int((key.get("bits") or 256) / 2),
                                       "nistQuantumSecurityLevel": 0}}})
            return ref
        ref = _ref("algo", key["label"].lower())
        comps.setdefault(ref, {"type": "cryptographic-asset", "bom-ref": ref, "name": key["label"],
                               "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                                   "primitive": "signature" if key["alg"] != "RSA" else "signature",
                                   "parameterSetIdentifier": str(key.get("bits") or ""),
                                   "cryptoFunctions": ["sign", "verify"], "nistQuantumSecurityLevel": 0}}})
        return ref

    def sig_algo(name: str) -> str:
        ref = _ref("algo", name)
        c = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                 "primitive": "signature", "cryptoFunctions": ["sign", "verify"], "nistQuantumSecurityLevel": 0}}}
        if name in SIG_OIDS:
            c["cryptoProperties"]["oid"] = SIG_OIDS[name]
        comps.setdefault(ref, c)
        return ref

    def kex_algo(name: str) -> str:
        prim, nqsl, csl = KEX.get(name, ("key-agree", 0, 0))
        ref = _ref("algo", name)
        comps.setdefault(ref, {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                               "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                                   "primitive": prim, "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"]
                                   if prim == "kem" else ["keygen"], "classicalSecurityLevel": csl,
                                   "nistQuantumSecurityLevel": nqsl}}})
        return ref

    def cert(c: dict) -> str:
        ref = _ref("cert", c["sha256"][:32])
        if ref in comps:
            return ref
        kalg = algo_for_key(c["key"])
        kref = _ref("key", c["spki_sha256"][:32])
        comps.setdefault(kref, {"type": "cryptographic-asset", "bom-ref": kref, "name": f"{c['key']['label']} public key",
                                "cryptoProperties": {"assetType": "related-crypto-material",
                                                     "relatedCryptoMaterialProperties": {
                                                         "type": "public-key", "algorithmRef": kalg,
                                                         "size": c["key"].get("bits") or 0}}})
        comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": c["cn"],
                      "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                          "subjectName": c["subject"], "issuerName": c["issuer"],
                          "notValidBefore": c["not_before"], "notValidAfter": c["not_after"],
                          "signatureAlgorithmRef": sig_algo(c["sig_alg"]), "subjectPublicKeyRef": kref,
                          "certificateFormat": "X.509", "certificateExtension": "crt"}},
                      "properties": [{"name": "cutover:role", "value": c.get("role") or ""},
                                     {"name": "cutover:p256-ca-key", "value": str(bool(c["p256"] and c["is_ca"])).lower()},
                                     {"name": "cutover:valid-on-2027-03-15", "value": str(c["valid_on_deadline"]).lower()}]}
        return ref

    for e in report["endpoints"]:
        if not e.get("reachable"):
            continue
        refs = []
        path = (e.get("paths") or [{}])[0].get("certs") or e.get("chain") or []
        for c in path:
            refs.append(cert(c))
        kex_refs = [kex_algo(g) for g in {e["tls"].get("browser_group"), e["tls"].get("classic_group")} if g]
        pref = _ref("proto", f"{e['id']}-{e['host']}-{e['port']}")
        ver = (e["tls"].get("best_version") or "").replace("TLS ", "")
        comps[pref] = {"type": "cryptographic-asset", "bom-ref": pref, "name": f"TLS {e['target']}",
                       "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                           "type": "tls", "version": ver, "cryptoRefArray": refs + kex_refs}},
                       "properties": [{"name": "cutover:grade", "value": e["grade"]},
                                      {"name": "cutover:headline", "value": e["headline"]},
                                      {"name": "cutover:post-quantum", "value": str(e.get("facts", {}).get("pq"))},
                                      {"name": "cutover:deadline", "value": str(e.get("facts", {}).get("deadline"))}]
                       + [{"name": "cutover:finding", "value": f"{f['code']} {f['title']}"} for f in e["findings"]]}
        deps[pref] = set(refs + kex_refs)
    m = report["meta"]
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": m["generated"],
                     "tools": {"components": [{"type": "application", "name": "CUTOVER", "version": __version__,
                                               "externalReferences": [{"type": "vcs", "url": "https://github.com/neatlabs-ai/cutover"}]}]},
                     "component": {"type": "application", "bom-ref": "scope", "name": m.get("title") or "CUTOVER scan"},
                     "properties": [{"name": "cutover:classification", "value": m.get("classification", "")},
                                    {"name": "cutover:chrome-root-store-version", "value": str(m["root_store"].get("version_major"))}]},
        "components": list(comps.values()),
        "dependencies": [{"ref": k, "dependsOn": sorted(v)} for k, v in deps.items()],
    }
