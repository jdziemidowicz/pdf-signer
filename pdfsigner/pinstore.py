"""Remember token PINs in the desktop keyring (GNOME Keyring, or any other
Secret Service provider) through libsecret.

PINs are stored per token *and* certificate: cards of one kind can share the
token label and serial (EuroCert CardOS cards all report serial "31"), and a
PIN offered to the wrong card costs a failed attempt there. A token whose
certificates are only readable after login is keyed with an empty
certificate.

All calls are asynchronous and must be made from the GTK main thread; the
keyring may show an unlock prompt.
"""

from __future__ import annotations

import logging

import gi

log = logging.getLogger(__name__)

try:
    gi.require_version("Secret", "1")
    from gi.repository import Secret
except (ValueError, ImportError):  # gir1.2-secret-1 not installed
    Secret = None

_SCHEMA = None


def available() -> bool:
    return Secret is not None


def _schema():
    global _SCHEMA
    if _SCHEMA is None:
        s = Secret.SchemaAttributeType.STRING
        _SCHEMA = Secret.Schema.new(
            "io.github.pdfsigner.PdfSigner.Pin", Secret.SchemaFlags.NONE,
            {"token-label": s, "token-serial": s, "certificate": s})
    return _SCHEMA


def _attrs(entry) -> dict[str, str]:
    return {
        "token-label": entry.token_label,
        "token-serial": entry.token_serial,
        "certificate": entry.cert.sha256.hex() if entry.cert is not None else "",
    }


def lookup(entry, callback) -> None:
    """Call callback(pin or None) with the PIN saved for `entry`."""
    if not available():
        callback(None)
        return

    def done(_src, res):
        try:
            pin = Secret.password_lookup_finish(res)
        except Exception as e:  # keyring locked and prompt dismissed, no service, ...
            log.info("keyring lookup failed: %r", e)
            pin = None
        callback(pin or None)

    Secret.password_lookup(_schema(), _attrs(entry), None, done)


def store(entry, pin: str) -> None:
    if not available() or not pin:
        return
    if entry.cert is not None:
        label = f"PDF Signer PIN for {entry.subject_name} on {entry.token_label}"
    else:
        label = f"PDF Signer PIN for {entry.token_label}"

    def done(_src, res):
        try:
            Secret.password_store_finish(res)
        except Exception as e:
            log.info("keyring store failed: %r", e)

    Secret.password_store(_schema(), _attrs(entry), Secret.COLLECTION_DEFAULT, label,
                          pin, None, done)


def clear(entry) -> None:
    if not available():
        return

    def done(_src, res):
        try:
            Secret.password_clear_finish(res)
        except Exception as e:
            log.info("keyring clear failed: %r", e)

    Secret.password_clear(_schema(), _attrs(entry), None, done)
