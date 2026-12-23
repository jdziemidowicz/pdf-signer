#!/usr/bin/env python3
"""List and delete certificates on a smart card or USB token (PKCS#11).

Run from the repository with the project venv:

    .venv/bin/python tools/card_certs.py                  # list certificates
    .venv/bin/python tools/card_certs.py delete 2 3       # delete entries 2 and 3
    .venv/bin/python tools/card_certs.py delete --expired # delete all expired ones

Listing needs no PIN. Deleting asks for the user PIN, saves a copy of each
certificate first and asks for confirmation. Uses the app's token module, so
the OpenSC CardOS 5.3 PIN workaround (pdfsigner/opensc_fix.py) is applied.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pdfsigner import token as tk  # noqa: E402  (sets up the OpenSC workaround on import)

import pkcs11  # noqa: E402
from asn1crypto import x509  # noqa: E402
from pkcs11 import Attribute, ObjectClass, TokenFlag  # noqa: E402

DEFAULT_MODULE = "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"
BACKUP_DIR = Path.home() / "card-cert-backups"


@dataclass
class Cert:
    number: int
    slot_id: int
    token_label: str
    token_serial: str
    cert_id: bytes
    label: str
    cert: x509.Certificate
    der: bytes

    @property
    def sha256(self) -> bytes:
        return hashlib.sha256(self.der).digest()

    @property
    def name(self) -> str:
        return tk._cn(self.cert.subject) or self.label or "(no name)"

    @property
    def issuer(self) -> str:
        return tk._cn(self.cert.issuer)

    @property
    def not_before(self) -> datetime:
        return self.cert["tbs_certificate"]["validity"]["not_before"].native

    @property
    def not_after(self) -> datetime:
        return self.cert["tbs_certificate"]["validity"]["not_after"].native

    @property
    def is_ca(self) -> bool:
        return tk._is_ca(self.cert)

    @property
    def expired(self) -> bool:
        return datetime.now(timezone.utc) > self.not_after

    def status(self) -> str:
        now = datetime.now(timezone.utc)
        if now > self.not_after:
            return "EXPIRED"
        if now < self.not_before:
            return "not yet"
        days = (self.not_after - now).days
        return f"valid ({days}d)" if days < 60 else "valid"


@dataclass
class Key:
    key_id: bytes
    label: str
    key_type: str
    bits: int | None
    modulus: int | None
    can_sign: bool
    can_decrypt: bool


def _attr(obj, attr, default=None):
    try:
        value = obj[attr]
    except Exception:
        return default
    return default if value is None else value


def cert_modulus(cert: x509.Certificate) -> int | None:
    try:
        if cert.public_key.algorithm == "rsa":
            return cert.public_key["public_key"].parsed["modulus"].native
    except Exception:
        pass
    return None


def read_private_keys(session) -> list[Key]:
    keys = []
    for o in session.get_objects({Attribute.CLASS: ObjectClass.PRIVATE_KEY}):
        key_type = _attr(o, Attribute.KEY_TYPE)
        raw = _attr(o, Attribute.MODULUS)
        modulus = int.from_bytes(bytes(raw), "big") if raw else None
        bits = modulus.bit_length() if modulus else _attr(o, Attribute.MODULUS_BITS)
        keys.append(Key(
            key_id=bytes(_attr(o, Attribute.ID, b"")),
            label=_attr(o, Attribute.LABEL, ""),
            key_type=getattr(key_type, "name", "?"),
            bits=bits,
            modulus=modulus,
            can_sign=bool(_attr(o, Attribute.SIGN, False)),
            can_decrypt=bool(_attr(o, Attribute.DECRYPT, False)),
        ))
    return keys


def token_entry(module: str, cert: Cert) -> tk.CertEntry:
    """What identifies the token that `cert` was listed from."""
    return tk.CertEntry(module=module, slot_id=cert.slot_id, token_label=cert.token_label,
                        token_serial=cert.token_serial, protected_auth=False, cert=cert.cert)


def find_token(entry: tk.CertEntry):
    """The token of `entry`, or None. Slot ids can move to another card when
    readers are re-plugged, so this also checks the label, serial and
    certificate, as the app does."""
    try:
        return tk._token_for(tk.load_module(entry.module), entry)
    except (RuntimeError, pkcs11.PKCS11Error) as e:
        print(f"Cannot use the token: {str(e) or type(e).__name__}", file=sys.stderr)
        return None


def login(entry: tk.CertEntry, rw: bool = False):
    """Ask for the user PIN and open a session. Returns None on failure."""
    token = find_token(entry)
    if token is None:
        return None
    label = entry.token_label
    if token.flags & TokenFlag.USER_PIN_LOCKED:
        print("The user PIN is blocked. Unblock it with the PUK first.", file=sys.stderr)
        return None
    if token.flags & TokenFlag.USER_PIN_FINAL_TRY:
        print("WARNING: one PIN attempt left. A wrong PIN will block the card.")
    elif token.flags & TokenFlag.USER_PIN_COUNT_LOW:
        print("WARNING: a wrong PIN was entered before; few attempts are left.")
    pin = getpass.getpass(f"User PIN for {label}: ")
    if not pin:
        print("No PIN entered.", file=sys.stderr)
        return None
    # Look again: the card may have been swapped while the PIN was typed, and a
    # PIN sent to the wrong card counts as a failed attempt there.
    token = find_token(entry)
    if token is None:
        return None
    try:
        return token.open(rw=rw, user_pin=pin)
    except pkcs11.PinIncorrect:
        print("Wrong PIN.", file=sys.stderr)
    except pkcs11.PinLocked:
        print("The PIN is blocked.", file=sys.stderr)
    except pkcs11.PKCS11Error as e:
        print(f"Cannot log in: {friendly(e)}", file=sys.stderr)
    return None


def print_keys(keys: list[Key], certs: list[Cert], verbose: bool) -> None:
    print("Private keys:")
    if not keys:
        print("  none found.\n")
        return
    print(f"  {'Key ID':<18} {'Type':<10} {'Usage':<13} Certificate")
    used = set()
    for k in keys:
        by_modulus = [c for c in certs if k.modulus and cert_modulus(c.cert) == k.modulus]
        by_id = [c for c in certs if k.key_id and c.cert_id == k.key_id]
        if by_modulus:
            match = ", ".join(f"#{c.number} ({c.status()})" for c in by_modulus)
            used.update(c.number for c in by_modulus)
        elif by_id and k.modulus and all(cert_modulus(c.cert) for c in by_id):
            match = f"none (ID of #{by_id[0].number}, but a different key)"
        elif by_id:
            match = ", ".join(f"#{c.number} ({c.status()}, by ID)" for c in by_id)
            used.update(c.number for c in by_id)
        else:
            match = "none on the card"
        kid = k.key_id.hex() or "(none)"
        if len(kid) > 18 and not verbose:
            kid = kid[:16] + "…"
        usage = "/".join(u for u, ok in (("sign", k.can_sign), ("decrypt", k.can_decrypt)) if ok)
        kind = f"{k.key_type} {k.bits}" if k.bits else k.key_type
        print(f"  {kid:<18} {kind:<10} {usage or '-':<13} {match}")
        if verbose and k.label:
            print(f"  {'':<18} label: {k.label}")
    orphans = [c for c in certs if c.number not in used and not c.is_ca]
    if orphans:
        print("Certificates without a private key: "
              + ", ".join(f"#{c.number}" for c in orphans))
    print()


def load_certs(module: str) -> list[Cert]:
    lib = tk.load_module(module)
    # A scan with the app's code repairs the OpenSC cache if the card needs it.
    tk.scan_module(module)
    found = []
    for slot in lib.get_slots(token_present=True):
        try:
            token = slot.get_token()
            with token.open() as session:
                objects = tk._read_certs(session)
        except pkcs11.PKCS11Error as e:
            print(f"Slot {slot.slot_id}: cannot read the token ({type(e).__name__})",
                  file=sys.stderr)
            continue
        label, serial = tk._token_ident(token)
        seen = set()
        for cert, cid, clabel in objects:
            der = cert.dump()
            if (der, cid) in seen:
                continue
            seen.add((der, cid))
            found.append(Cert(0, slot.slot_id, label, serial, cid, clabel, cert, der))
    found.sort(key=lambda c: (c.slot_id, c.is_ca, c.not_after))
    for i, c in enumerate(found, 1):
        c.number = i
    return found


def print_list(certs: list[Cert], verbose: bool) -> None:
    if not certs:
        print("No certificates found. Is the card in the reader?")
        return
    token = None
    for c in certs:
        if c.slot_id != token:
            token = c.slot_id
            print(f"\nToken: {c.token_label} (slot {c.slot_id})")
            print(f"{'#':>3}  {'Status':<12} {'Valid from':<10}  {'Valid until':<10}  Name")
        kind = " [CA]" if c.is_ca else ""
        print(f"{c.number:>3}  {c.status():<12} {c.not_before:%Y-%m-%d}  "
              f"{c.not_after:%Y-%m-%d}  {c.name}{kind}")
        if verbose:
            print(f"     issuer: {c.issuer}")
            print(f"     ID: {c.cert_id.hex() or '(none)'}   label: {c.label or '(none)'}")
            print(f"     SHA-256: {c.sha256.hex()}")
    print()


def friendly(e: Exception) -> str:
    name = type(e).__name__
    if name in ("TokenWriteProtected", "FunctionNotSupported", "ActionProhibited",
                "AttributeReadOnly", "GeneralError"):
        return ("the card doesn't allow deleting this object. Cards personalised by "
                "the issuer often block it; only the issuer's tool may be able to.")
    if name == "SessionReadOnly":
        return "the token only allows read-only sessions."
    if name == "UserNotLoggedIn":
        return ("the card reports that the login doesn't allow deleting this object. "
                "This tool logs in only with the user PIN.")
    return f"{name}: {e}"


def delete(certs: list[Cert], args) -> int:
    if args.expired:
        targets = [c for c in certs if c.expired]
        if not targets:
            print("There are no expired certificates.")
            return 0
    else:
        by_number = {c.number: c for c in certs}
        missing = [n for n in args.numbers if n not in by_number]
        if missing or not args.numbers:
            print("Give the numbers shown by the list command, or --expired.", file=sys.stderr)
            return 2
        targets = [by_number[n] for n in dict.fromkeys(args.numbers)]

    if len({c.slot_id for c in targets}) > 1:
        print("Delete certificates from one token at a time.", file=sys.stderr)
        return 2

    # Never delete a key pair that a remaining certificate still uses.
    if args.keys:
        for t in targets:
            shared = [c for c in certs if c not in targets
                      and c.slot_id == t.slot_id and c.cert_id == t.cert_id]
            if shared or not t.cert_id:
                print(f"#{t.number}: its key is shared with certificate "
                      f"#{shared[0].number if shared else '?'} (same ID) or has no ID; "
                      "run again without --keys.", file=sys.stderr)
                return 2

    print("\nThese certificates will be deleted from the card:")
    for t in targets:
        print(f"  #{t.number}  {t.status():<12} until {t.not_after:%Y-%m-%d}  {t.name}")
    if args.keys:
        print("Their private and public keys will be deleted too. "
              "A deleted private key cannot be recovered.")
    if any(not t.expired for t in targets):
        print("WARNING: at least one of them has not expired.")
    if not args.yes and input("Type 'delete' to continue: ").strip() != "delete":
        print("Nothing was deleted.")
        return 1

    entry = token_entry(args.module, targets[0])
    token = find_token(entry)
    if token is None:
        print("Nothing was deleted.", file=sys.stderr)
        return 1
    if token.flags & TokenFlag.USER_PIN_LOCKED:
        print("The user PIN is blocked. Unblock it with the PUK first.", file=sys.stderr)
        return 1

    BACKUP_DIR.mkdir(mode=0o700, exist_ok=True)
    for t in targets:
        path = BACKUP_DIR / f"{t.not_after:%Y%m%d}-{t.sha256.hex()[:12]}.der"
        path.write_bytes(t.der)
        print(f"Saved a copy of #{t.number} to {path}")

    session = login(entry, rw=True)
    if session is None:
        print("Nothing was deleted.", file=sys.stderr)
        return 1

    with session:
        for t in targets:
            objs = [o for o in session.get_objects({Attribute.CLASS: ObjectClass.CERTIFICATE})
                    if hashlib.sha256(bytes(o[Attribute.VALUE])).digest() == t.sha256]
            if args.keys:
                # Private key last: it is the only object that can't be restored.
                for cls in (ObjectClass.PUBLIC_KEY, ObjectClass.PRIVATE_KEY):
                    objs += list(session.get_objects({Attribute.CLASS: cls,
                                                      Attribute.ID: t.cert_id}))
            if not objs:
                print(f"#{t.number}: not found on the card any more.")
                continue
            for o in objs:
                what = {ObjectClass.CERTIFICATE: "certificate",
                        ObjectClass.PRIVATE_KEY: "private key",
                        ObjectClass.PUBLIC_KEY: "public key"}[o.object_class]
                try:
                    o.destroy()
                    print(f"#{t.number}: deleted {what}.")
                except pkcs11.PKCS11Error as e:
                    # Stop at the first refusal: OpenSC's write path on cards it
                    # can't modify has crashed the process on a later call.
                    print(f"#{t.number}: could not delete {what}: {friendly(e)}\n"
                          "Stopped; nothing else was attempted.", file=sys.stderr)
                    return 1
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--module", default=DEFAULT_MODULE, help="PKCS#11 module path")
    sub = p.add_subparsers(dest="cmd")
    ls = sub.add_parser("list", help="list certificates (default)")
    ls.add_argument("-v", "--verbose", action="store_true", help="show issuer, ID and fingerprint")
    ls.add_argument("-k", "--keys", action="store_true",
                    help="also list private keys (asks for the PIN)")
    d = sub.add_parser("delete", help="delete certificates by number")
    d.add_argument("numbers", type=int, nargs="*", help="numbers from the list")
    d.add_argument("--expired", action="store_true", help="delete every expired certificate")
    d.add_argument("--keys", action="store_true",
                   help="also delete the certificate's private and public key")
    d.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    args = p.parse_args()

    try:
        certs = load_certs(args.module)
    except Exception as e:
        print(f"Cannot load {args.module}: {e!r}", file=sys.stderr)
        return 1
    if args.cmd == "delete":
        if args.expired and args.numbers:
            print("Use either numbers or --expired.", file=sys.stderr)
            return 2
        print_list(certs, verbose=False)
        return delete(certs, args)
    verbose = getattr(args, "verbose", False)
    print_list(certs, verbose)
    if not getattr(args, "keys", False):
        return 0
    entries = {c.slot_id: token_entry(args.module, c) for c in certs}
    if not entries:
        for slot in tk.load_module(args.module).get_slots(token_present=True):
            label, serial = tk._token_ident(slot.get_token())
            entries[slot.slot_id] = tk.CertEntry(
                module=args.module, slot_id=slot.slot_id, token_label=label,
                token_serial=serial, protected_auth=False)
    status = 0
    for slot_id, entry in sorted(entries.items()):
        session = login(entry)
        if session is None:
            status = 1
            continue
        with session:
            keys = read_private_keys(session)
        if len(entries) > 1:
            print(f"Token: {entry.token_label} (slot {slot_id})")
        print_keys(keys, [c for c in certs if c.slot_id == slot_id], verbose)
    return status


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nCancelled.")
        sys.exit(130)
