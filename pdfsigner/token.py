"""PKCS#11 (USB token / smart card) discovery and access."""

from __future__ import annotations

import glob
import logging
import os
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone

import pkcs11
from asn1crypto import x509
from pkcs11 import Attribute, ObjectClass, TokenFlag

from . import opensc_fix

log = logging.getLogger(__name__)

# Must happen before any PKCS#11 module is loaded (see opensc_fix).
opensc_fix.setup_environment()
_repaired: set[tuple[str, str]] = set()

# Well-known PKCS#11 modules of popular token / smart card vendors.
# Missing files are skipped; users can add their own in Preferences.
KNOWN_MODULES = [
    # OpenSC (most smart cards, CryptoTech/Certum, many national eID cards)
    "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
    "/usr/lib64/opensc-pkcs11.so",
    "/usr/lib/opensc-pkcs11.so",
    # Certum (proCertum CardManager / SmartSign)
    "/opt/proCertumCardManager/cryptoCertum3PKCS.so",
    "/opt/proCertumSmartSign/cryptoCertum3PKCS.so",
    "/usr/lib/cryptoCertum3PKCS.so",
    "/usr/lib/libcrypto3PKCS.so",
    # SafeNet / Thales eToken, IDPrime
    "/usr/lib/libeTPkcs11.so",
    "/usr/lib64/libeTPkcs11.so",
    "/usr/lib/libIDPrimePKCS11.so",
    "/usr/lib/x86_64-linux-gnu/libIDPrimePKCS11.so",
    # YubiKey PIV
    "/usr/lib/x86_64-linux-gnu/libykcs11.so",
    "/usr/lib/libykcs11.so",
    "/usr/local/lib/libykcs11.so",
    # Gemalto / Thales classic client
    "/usr/lib/pkcs11/libgclib.so",
    "/usr/lib/libgtop11dotnet.so",
    # Bit4id
    "/usr/lib/libbit4ipki.so",
    "/usr/lib/bit4id/libbit4ipki.so",
    # Athena / Charismathics / Watchdata / ePass / ACS
    "/usr/lib/libASEP11.so",
    "/usr/lib/libcmP11.so",
    "/usr/lib/watchdata/lib/libwdpkcs.so",
    "/usr/lib/libcastle.so.1.0.0",
    "/usr/lib/libshuttle_p11v220.so",
    # Encard / KIR Szafir / Sigillum / EuroCert (Polish qualified signatures)
    "/usr/lib/libencardpkcs11.so",
    "/opt/szafir/libccpkip11.so",
    "/usr/lib/libccpkip11.so",
    "/usr/lib/libsigillum.so",
    "/usr/lib/libEuroCertPkcs11.so",
]

# Modules that never hold signing keys or that duplicate other modules.
_SKIP_BASENAMES = {
    "p11-kit-trust.so",
    "p11-kit-proxy.so",
    "p11-kit-client.so",
    "gnome-keyring-pkcs11.so",
    "pkcs11-spy.so",
    "onepin-opensc-pkcs11.so",
    "libnssckbi.so",
}


def _p11kit_registered_modules() -> list[str]:
    """Modules registered with p11-kit (vendor installers often do this)."""
    found = []
    for pattern in ("/usr/share/p11-kit/modules/*.module",
                    "/etc/pkcs11/modules/*.module",
                    os.path.expanduser("~/.config/pkcs11/modules/*.module")):
        for conf in glob.glob(pattern):
            try:
                with open(conf) as f:
                    for line in f:
                        key, _, val = line.partition(":")
                        if key.strip() == "module":
                            path = val.strip()
                            if not os.path.isabs(path):
                                path = os.path.join("/usr/lib/x86_64-linux-gnu/pkcs11", path)
                            found.append(path)
            except OSError:
                pass
    return found


def detect_modules(custom: list[str] | None = None) -> list[str]:
    """Return existing PKCS#11 module paths, de-duplicated by real path."""
    candidates = list(custom or [])
    candidates += KNOWN_MODULES
    candidates += _p11kit_registered_modules()
    candidates += sorted(glob.glob("/usr/lib/x86_64-linux-gnu/pkcs11/*.so"))
    seen, result = set(), []
    for path in candidates:
        if not path or not os.path.isfile(path):
            continue
        if os.path.basename(path) in _SKIP_BASENAMES and path not in (custom or []):
            continue
        real = os.path.realpath(path)
        if real in seen:
            continue
        seen.add(real)
        result.append(path)
    return result


# python-pkcs11 must not initialise the same library twice.
_libs: dict[str, pkcs11.lib] = {}
_libs_lock = threading.Lock()


def load_module(path: str) -> pkcs11.lib:
    real = os.path.realpath(path)
    with _libs_lock:
        lib = _libs.get(real)
        if lib is None:
            lib = pkcs11.lib(path)
            _libs[real] = lib
        return lib


def _cn(name: x509.Name) -> str:
    try:
        native = name.native
    except Exception:
        return ""
    for key in ("common_name", "organization_name", "surname"):
        val = native.get(key)
        if val:
            return val if isinstance(val, str) else ", ".join(val)
    return name.human_friendly


_CURVE_NAMES = {
    "secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521",
    "brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1",
    "brainpoolp512r1": "brainpoolP512r1",
}


@dataclass
class CertEntry:
    """A certificate found on a token (or a locked token whose certs need a PIN)."""

    module: str
    slot_id: int
    token_label: str
    token_serial: str
    protected_auth: bool  # PIN is entered on the reader's pin pad
    cert: x509.Certificate | None = None
    cert_id: bytes = b""
    cert_label: str = ""
    chain: list[x509.Certificate] = field(default_factory=list)

    @property
    def locked(self) -> bool:
        return self.cert is None

    @property
    def subject_name(self) -> str:
        return _cn(self.cert.subject) if self.cert else ""

    @property
    def issuer_name(self) -> str:
        return _cn(self.cert.issuer) if self.cert else ""

    @property
    def not_after(self) -> datetime | None:
        return self.cert.not_valid_after if self.cert else None

    @property
    def expired(self) -> bool:
        if not self.cert:
            return False
        now = datetime.now(timezone.utc)
        return not (self.cert.not_valid_before <= now <= self.cert.not_valid_after)

    def validity_problem(self) -> str | None:
        """Why the certificate can't be used to sign now, or None."""
        if not self.cert:
            return None
        now = datetime.now(timezone.utc)
        if now < self.cert.not_valid_before:
            return (f"The certificate is not valid until "
                    f"{self.cert.not_valid_before:%Y-%m-%d}. Use a valid certificate.")
        if now > self.cert.not_valid_after:
            return (f"The certificate expired on {self.cert.not_valid_after:%Y-%m-%d}. "
                    "Use a valid certificate.")
        return None

    @property
    def key_type(self) -> str:
        """e.g. "RSA 2048-bit" or "ECC P-256"; "" if unknown."""
        if not self.cert:
            return ""
        pub = self.cert.public_key
        try:
            algo = pub.algorithm
            if algo == "rsa":
                return f"RSA {pub.bit_size}-bit"
            if algo == "ec":
                kind, curve = pub.curve
                if kind == "named":
                    return f"ECC {_CURVE_NAMES.get(curve, curve)}"
                return f"ECC {pub.bit_size}-bit"
            if algo in ("ed25519", "ed448"):
                return algo.capitalize()  # "Ed25519"
            return algo.upper()
        except Exception:  # unusual key encodings: don't break the list
            return ""

    @property
    def non_repudiation(self) -> bool:
        if not self.cert:
            return False
        ku = self.cert.key_usage_value
        return bool(ku and "non_repudiation" in ku.native)

    def key(self) -> tuple:
        return (self.module, self.token_serial, self.cert_id.hex())

    def describe(self) -> str:
        if self.locked:
            return f"{self.token_label} — enter PIN to read certificates"
        parts = [self.subject_name]
        if self.issuer_name:
            parts.append(f"issued by {self.issuer_name}")
        if self.not_after:
            parts.append(f"valid until {self.not_after:%Y-%m-%d}")
        if self.expired:
            parts.append("EXPIRED")
        return " · ".join(parts)


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.ca)
    except Exception:
        return False


def _read_certs(session) -> list[tuple[x509.Certificate, bytes, str]]:
    certs = []
    for obj in session.get_objects({Attribute.CLASS: ObjectClass.CERTIFICATE}):
        try:
            value = obj[Attribute.VALUE]
            cert = x509.Certificate.load(value)
            cert.native  # force parsing so broken objects are skipped here
        except Exception as e:
            log.debug("skipping unreadable certificate object: %s", e)
            continue
        try:
            cid = bytes(obj[Attribute.ID])
        except Exception:
            cid = b""
        try:
            label = obj[Attribute.LABEL]
        except Exception:
            label = ""
        certs.append((cert, cid, label))
    return certs


def _issuer_chain(cert: x509.Certificate, cas: list[x509.Certificate]) -> list[x509.Certificate]:
    """The CA certificates (from `cas`) that issued `cert`, its issuer's issuer
    and so on, so a signature carries only its own chain and not unrelated
    certificates that happen to be on the token."""
    chain, cur, seen = [], cert, {cert.dump()}
    while cur.self_signed == "no":
        cands = [c for c in cas if c.subject == cur.issuer and c.dump() not in seen]
        aki = cur.authority_key_identifier
        if aki and len(cands) > 1:  # several CAs with that name (key rollover)
            cands = [c for c in cands if c.key_identifier == aki] or cands
        if not cands:
            break
        cur = cands[0]
        chain.append(cur)
        seen.add(cur.dump())
    return chain


def _entries_from_certs(base: dict, certs) -> list[CertEntry]:
    ca_certs = [c for c, _, _ in certs if _is_ca(c)]
    # Signing candidates are end-entity certs; if a token holds only CA-flagged
    # certs (e.g. self-signed test certificates), offer those.
    only_ca = all(_is_ca(c) for c, _, _ in certs)
    entries, seen = [], set()
    for cert, cid, label in certs:
        if _is_ca(cert) and not only_ca:
            continue
        dedup = (cert.sha256, cid)
        if dedup in seen:
            continue
        seen.add(dedup)
        entries.append(CertEntry(**base, cert=cert, cert_id=cid, cert_label=label,
                                 chain=_issuer_chain(cert, ca_certs)))
    return entries


def scan_module(path: str) -> list[CertEntry]:
    """List signing certificates on all tokens served by one module."""
    lib = load_module(path)
    entries, needs_repair = _scan_lib(lib, path)
    if needs_repair:
        repaired = False
        for serial in needs_repair:
            _repaired.add((os.path.realpath(path), serial))
            repaired |= opensc_fix.repair_token(serial)
        if repaired:
            log.info("reloading %s after OpenSC cache repair", path)
            lib.reinitialize()
            entries, _ = _scan_lib(lib, path)
    return entries


def _token_ident(token) -> tuple[str, str]:
    """(label, serial) as shown to the user and stored in CertEntry."""
    label = (token.label or "Token").strip()
    serial = token.serial
    serial = (serial or b"").decode(errors="replace") if isinstance(serial, bytes) \
        else str(serial or "")
    return label, serial.strip()


def _scan_lib(lib, path: str) -> tuple[list[CertEntry], list[str]]:
    entries, needs_repair = [], []
    opensc_fix.drop_card_data()
    for slot in lib.get_slots(token_present=True):
        try:
            token = slot.get_token()
        except pkcs11.PKCS11Error as e:
            log.info("%s slot %s: cannot read token: %r", path, slot.slot_id, e)
            continue
        if not token.flags & TokenFlag.TOKEN_INITIALIZED:
            continue
        label, serial = _token_ident(token)
        base = dict(
            module=path,
            slot_id=slot.slot_id,
            token_label=label,
            token_serial=serial,
            protected_auth=bool(token.flags & TokenFlag.PROTECTED_AUTHENTICATION_PATH),
        )
        try:
            with token.open() as session:
                found = _entries_from_certs(base, _read_certs(session))
        except pkcs11.PKCS11Error as e:
            log.info("%s %s: cannot list certificates: %r", path, base["token_label"], e)
            found = []
        if found:
            entries.extend(found)
        elif token.flags & TokenFlag.LOGIN_REQUIRED:
            # Some tokens only reveal certificates after login.
            entries.append(CertEntry(**base))
        if (opensc_fix.is_opensc(path)
                and not token.flags & TokenFlag.USER_PIN_INITIALIZED
                and (os.path.realpath(path), base["token_serial"]) not in _repaired
                and base["token_serial"] not in needs_repair):
            needs_repair.append(base["token_serial"])
    return entries, needs_repair




# Two threads using the same module at once can corrupt memory in the
# PKCS#11 module (seen with SoftHSM: segfaults, "unaligned tcache chunk").
# Scans take this lock; the signing worker holds it while signing.
token_lock = threading.RLock()


def scan_all(modules: list[str]) -> tuple[list[CertEntry], list[str]]:
    """Scan all modules. Returns (entries, error messages)."""
    with token_lock:
        return _scan_all(modules)


def _scan_all(modules: list[str]) -> tuple[list[CertEntry], list[str]]:
    entries, errors = [], []
    for path in modules:
        try:
            entries.extend(scan_module(path))
        except Exception as e:
            log.info("module %s failed: %r", path, e)
            errors.append(f"{os.path.basename(path)}: {e!r}")
    # Usable, qualified (non-repudiation) certificates first
    entries.sort(key=lambda e: (e.locked, e.expired, not e.non_repudiation, e.subject_name))
    return entries, errors


def unlock_entry(entry: CertEntry, pin: str | None) -> list[CertEntry]:
    """For a locked token: log in and read the certificates."""
    lib = load_module(entry.module)
    token = _token_for(lib, entry)
    with token.open(user_pin=_pin_arg(entry, pin)) as session:
        base = dict(module=entry.module, slot_id=entry.slot_id,
                    token_label=entry.token_label, token_serial=entry.token_serial,
                    protected_auth=entry.protected_auth)
        return _entries_from_certs(base, _read_certs(session))


def _pin_arg(entry: CertEntry, pin: str | None):
    if entry.protected_auth and not pin:
        return pkcs11.PROTECTED_AUTH
    return pin


def _token_for(lib, entry: CertEntry):
    """Find the token `entry` came from.

    Match on label and serial, not on the slot id alone: with several readers,
    slot ids can move to another card after re-plugging, and a PIN sent to
    the wrong card counts as a failed attempt there. Label and serial both
    count because OpenSC shows one card as several slots (one per PIN) with
    the same serial. They aren't always enough: some cards of one kind share
    both (EuroCert CardOS cards have serial "31"), and one may have been
    swapped for another since the scan. So a token must also show the chosen
    certificate, even if it is the only match. The slot id only decides
    between slots that all do, or for a token whose certificates can't be
    read without a login."""
    matches = []
    opensc_fix.drop_card_data()
    for slot in lib.get_slots(token_present=True):
        try:
            tok = slot.get_token()
        except pkcs11.PKCS11Error as e:
            log.info("slot %s: cannot read token: %r", slot.slot_id, e)
            continue
        if _token_ident(tok) == (entry.token_label, entry.token_serial):
            matches.append((slot.slot_id, tok))
    if matches and entry.cert is not None:
        # The scan read this certificate without a login, so the right token
        # still shows it.
        matches = [m for m in matches if _holds_cert(m[1], entry.cert)]
        if not matches:
            raise RuntimeError(f"The token “{entry.token_label}” that is plugged in doesn't "
                               "hold the selected certificate. The PIN was not sent to it. "
                               "Plug in the right token, or press refresh in the signing "
                               "dialog and choose a certificate again.")
    if len(matches) > 1:
        same_slot = [m for m in matches if m[0] == entry.slot_id]
        if same_slot:
            matches = same_slot
    if len(matches) == 1:
        return matches[0][1]
    if matches:
        raise RuntimeError(f"Several tokens named “{entry.token_label}” are connected and "
                           "they can't be told apart. Unplug the ones you don't need "
                           "and try again.")
    raise RuntimeError(f"Token “{entry.token_label}” not found. Is it plugged in?")


def _holds_cert(token, cert: x509.Certificate) -> bool:
    """True if the token shows `cert` without a login."""
    try:
        with token.open() as session:
            return any(c.sha256 == cert.sha256 for c, _, _ in _read_certs(session))
    except pkcs11.PKCS11Error as e:
        log.info("cannot list certificates on %s: %r", _token_ident(token)[0], e)
        return False


def open_signing_session(entry: CertEntry, pin: str | None):
    """Open a logged-in session on the token holding `entry`."""
    lib = load_module(entry.module)
    token = _token_for(lib, entry)
    return token.open(user_pin=_pin_arg(entry, pin))


def resolve_locked(session, entry: CertEntry) -> CertEntry:
    """After login, pick the signing certificate of a token that was locked."""
    base = dict(module=entry.module, slot_id=entry.slot_id,
                token_label=entry.token_label, token_serial=entry.token_serial,
                protected_auth=entry.protected_auth)
    found = _entries_from_certs(base, _read_certs(session))
    if not found:
        raise RuntimeError("No certificate found on the token")
    found = [e for e in found if not e.expired]
    if not found:
        raise RuntimeError("All certificates on the token have expired. "
                           "Use a token with a valid certificate.")
    found.sort(key=lambda e: not e.non_repudiation)
    return found[0]


def find_private_key_id(session, entry: CertEntry) -> bytes | None:
    """Find the ID of the private key that belongs to the certificate."""
    keys = list(session.get_objects({Attribute.CLASS: ObjectClass.PRIVATE_KEY}))
    if not keys:
        raise RuntimeError("No private key found on the token (wrong PIN or empty token?)")

    def kid(k):
        try:
            return bytes(k[Attribute.ID])
        except Exception:
            return None

    if entry.cert_id and any(kid(k) == entry.cert_id for k in keys):
        return entry.cert_id
    if len(keys) == 1:
        return kid(keys[0])
    # Match RSA keys by modulus
    pub = entry.cert.public_key
    if pub.algorithm == "rsa":
        modulus = pub["public_key"].parsed["modulus"].native
        for k in keys:
            try:
                if int.from_bytes(k[Attribute.MODULUS], "big") == modulus:
                    return kid(k)
            except Exception:
                continue
    raise RuntimeError("Could not find the private key matching the selected certificate")


def use_raw_mechanism(session, entry: CertEntry) -> bool:
    """True if the token can't hash+sign in one step (e.g. CardOS via OpenSC
    lacks CKM_SHA256_RSA_PKCS), so the digest must be computed on the host."""
    from pkcs11 import Mechanism

    try:
        mechs = session.token.slot.get_mechanisms()
    except Exception as e:
        log.info("cannot query mechanisms: %r", e)
        return False
    algo = entry.cert.public_key.algorithm if entry.cert else "rsa"
    if algo == "rsa":
        combined, raw = Mechanism.SHA256_RSA_PKCS, Mechanism.RSA_PKCS
    elif algo == "ec":
        combined, raw = Mechanism.ECDSA_SHA256, Mechanism.ECDSA
    else:
        return False
    return combined not in mechs and raw in mechs


def pss_raw_mechanism(session) -> bool:
    """For RSA-PSS: False if the token can hash and sign in one step
    (CKM_SHA256_RSA_PKCS_PSS), True if the digest must be computed on the host
    (only CKM_RSA_PKCS_PSS, e.g. CardOS via OpenSC). Raises if it can't do
    RSA-PSS at all."""
    from pkcs11 import Mechanism

    try:
        mechs = session.token.slot.get_mechanisms()
    except Exception as e:
        log.info("cannot query mechanisms: %r", e)
        return False
    if Mechanism.SHA256_RSA_PKCS_PSS in mechs:
        return False
    if Mechanism.RSA_PKCS_PSS in mechs:
        return True
    raise RuntimeError("This token can't sign with RSA-PSS. "
                       "Turn off “Use RSA-PSS” and sign again.")
