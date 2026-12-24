"""Describes a certificate's public key for the user."""

from __future__ import annotations

from asn1crypto import x509

_CURVE_NAMES = {
    "secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521",
    "brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1",
    "brainpoolp512r1": "brainpoolP512r1",
}


def key_size(cert: x509.Certificate) -> str:
    """The RSA key size or the curve, e.g. "2048-bit" or "P-256"; "" if unknown."""
    try:
        pub = cert.public_key
        if pub.algorithm == "ec":
            kind, curve = pub.curve
            if kind == "named":
                return _CURVE_NAMES.get(curve, curve)
        if pub.algorithm in ("rsa", "dsa", "ec"):
            return f"{pub.bit_size}-bit"
    except Exception:  # unusual key encodings
        pass
    return ""


def key_type(cert: x509.Certificate) -> str:
    """e.g. "RSA 2048-bit" or "ECC P-256"; "" if unknown."""
    try:
        algo = cert.public_key.algorithm
    except Exception:  # unusual key encodings
        return ""
    if algo in ("ed25519", "ed448"):
        return algo.capitalize()  # "Ed25519"
    name = "ECC" if algo == "ec" else algo.upper()
    return f"{name} {key_size(cert)}".rstrip()
