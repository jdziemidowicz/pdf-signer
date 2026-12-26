"""Opening password-protected PDFs.

Only the standard (password) encryption is supported, not files encrypted to
recipients' certificates. A file may need a password to open (the user
password), or open freely but carry restrictions that only the permissions
(owner) password lifts.
"""

from __future__ import annotations

import io

from pyhanko.pdf_utils.crypt import AuthStatus, StandardSecurityHandler
from pyhanko.pdf_utils.crypt.api import PdfMacStatus
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.reader import PdfFileReader

# Signing always adds a new signature field. That takes both permissions
# (ISO 32000-2, table 22, bits 4 and 6); "form filling" alone only allows
# signing a field that already exists.
_NEW_FIELD = (StandardPermissions.ALLOW_MODIFICATION_GENERIC
              | StandardPermissions.ALLOW_ANNOTS_FORM_FILLING)


class PasswordNeeded(Exception):
    """The password is missing or wrong."""

    def __init__(self):
        super().__init__("The password for this document is missing or incorrect.")


def _patch_direct_encrypt_dict():
    """Let pyHanko update files whose trailer holds the encryption dictionary
    itself instead of a reference to it (MuPDF writes them like that).

    When writing, pyHanko compares each object's number with the encryption
    dictionary's, to leave that one unencrypted, and fails because a direct
    dictionary has none. Give it a number no object has. The dictionary is
    then written into the new trailer directly again, never encrypted.
    """
    from pyhanko.pdf_utils import generic

    original = PdfFileReader.encrypt_dict.fget

    def encrypt_dict(self):
        result = original(self)
        if result is not None:
            raw = self.trailer.raw_get("/Encrypt")
            if not isinstance(raw, generic.IndirectObject):
                raw.idnum = -1
        return result

    PdfFileReader.encrypt_dict = property(encrypt_dict)


_patch_direct_encrypt_dict()


def _check_handler(reader: PdfFileReader) -> None:
    if reader.encrypted and not isinstance(reader.security_handler, StandardSecurityHandler):
        raise RuntimeError("This PDF is encrypted with a certificate instead of a password. "
                           "Such files are not supported.")


def check_supported(data: bytes) -> None:
    """Raise if `data` is a PDF encrypted in a way that isn't supported. Says
    nothing about files that can't be read at all."""
    try:
        reader = PdfFileReader(io.BytesIO(data), strict=False)
        reader.encrypted
    except Exception:
        return
    _check_handler(reader)


def _unlock(reader: PdfFileReader, password: str | None) -> bool:
    """Unlock `reader` if it is encrypted. Returns whether a signature may be
    added."""
    if not reader.encrypted:
        return True
    _check_handler(reader)
    try:
        auth = reader.decrypt(password or "")
    except (UnicodeError, ValueError):  # characters no password can have
        raise PasswordNeeded() from None
    if auth.mac_status == PdfMacStatus.FAILED:
        raise RuntimeError("This encrypted PDF was changed without its password, "
                           "so it can't be trusted.")
    if auth.status == AuthStatus.FAILED:
        raise PasswordNeeded()
    if auth.status == AuthStatus.OWNER:
        return True
    return auth.permission_flags is None or _NEW_FIELD in auth.permission_flags


def open_reader(data: bytes, password: str | None = None) -> PdfFileReader:
    """A pyHanko reader for `data`, unlocked with `password` if encrypted.
    Without a password, files that open freely are unlocked too."""
    reader = PdfFileReader(io.BytesIO(data), strict=False)
    _unlock(reader, password)
    return reader


def may_sign(data: bytes, password: str | None = None) -> bool:
    """Whether the author's restrictions let someone with `password` add a
    signature. Raises PasswordNeeded if it doesn't open the document."""
    return _unlock(PdfFileReader(io.BytesIO(data), strict=False), password)
