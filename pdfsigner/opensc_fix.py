"""Workaround for OpenSC not seeing the user PIN on some CardOS 5.x cards.

On these cards (e.g. EuroCert qualified signature cards) the PKCS#15 PIN
directory (AODF) is a linear-variable record file. Reading a record returns
the data together with the warning status 62 82 ("end of record reached
before Le bytes"), which OpenSC's CardOS driver treats as an error. OpenSC
then believes the card has no user PIN, and C_Login fails with
CKR_USER_PIN_NOT_INITIALIZED.

OpenSC can read PKCS#15 files from an on-disk cache instead of the card.
We point OpenSC at a private config with file caching enabled and place the
AODF, read with `opensc-tool -f` (which tolerates the warning), in the cache.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
from pathlib import Path

log = logging.getLogger(__name__)

CACHE_ROOT = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "pdf-signer"
OPENSC_CACHE = CACHE_ROOT / "opensc-cache"
OPENSC_CONF = CACHE_ROOT / "opensc.conf"
SYSTEM_CONF = "/etc/opensc/opensc.conf"

_enabled = False


def _system_conf_is_default() -> bool:
    """True if the system opensc.conf sets nothing we would lose by replacing it."""
    try:
        text = Path(SYSTEM_CONF).read_text()
    except OSError:
        return True
    text = re.sub(r"#.*", "", text)
    text = re.sub(r"\s+", "", text)
    return text in ("", "appdefault{}")


def setup_environment() -> None:
    """Must run before any PKCS#11 module is loaded."""
    global _enabled
    if "OPENSC_CONF" in os.environ:
        log.info("OPENSC_CONF set by user; CardOS PIN workaround disabled")
        return
    if not _system_conf_is_default():
        log.info("custom %s present; CardOS PIN workaround disabled", SYSTEM_CONF)
        return
    try:
        OPENSC_CACHE.mkdir(parents=True, exist_ok=True)
        # Start each run with a fresh cache so changes on the card are seen.
        for f in OPENSC_CACHE.iterdir():
            if f.is_file():
                f.unlink()
        OPENSC_CONF.write_text(
            "app default {\n"
            "  framework pkcs15 {\n"
            "    use_file_caching = public;\n"
            f"    file_cache_dir = {OPENSC_CACHE};\n"
            "  }\n"
            "}\n"
        )
    except OSError as e:
        log.info("cannot set up OpenSC cache: %r", e)
        return
    os.environ["OPENSC_CONF"] = str(OPENSC_CONF)
    _enabled = True


def is_opensc(module_path: str) -> bool:
    return "opensc" in os.path.basename(module_path).lower()


def _parse_dump(text: str) -> dict[str, tuple[str, object]]:
    """Parse `opensc-tool -f` output: path -> ("data", bytes) or ("records", [bytes])."""
    files: dict[str, tuple[str, object]] = {}
    path = None
    records: list[bytearray] | None = None
    data = bytearray()
    hexline = re.compile(r"^([0-9A-Fa-f]{8}): ((?:[0-9A-Fa-f]{2} ?)+)")

    def flush():
        if path is None:
            return
        if records is not None:
            files[path] = ("records", [bytes(r) for r in records])
        elif data:
            files[path] = ("data", bytes(data))

    for line in text.splitlines():
        m = re.match(r"^\s*([0-9a-fA-F]{4,})\s.*type:", line)
        if m:
            flush()
            path, records, data = m.group(1).lower(), None, bytearray()
            continue
        if re.match(r"^Record \d+", line.strip()):
            if records is None:
                records = []
            records.append(bytearray())
            continue
        m = hexline.match(line)
        if m and path:
            chunk = bytes.fromhex(m.group(2).replace(" ", ""))
            if records is not None:
                records[-1] += chunk
            else:
                data += chunk
    flush()
    return files


def _tlv(buf: bytes):
    """Iterate (tag, value) over simple BER TLVs."""
    i = 0
    while i + 2 <= len(buf):
        tag = buf[i]
        ln = buf[i + 1]
        i += 2
        if ln & 0x80:
            n = ln & 0x7F
            ln = int.from_bytes(buf[i:i + n], "big")
            i += n
        yield tag, buf[i:i + ln]
        i += ln


def _aodf_paths(odf: bytes, df: str) -> list[str]:
    paths = []
    for tag, val in _tlv(odf):
        if tag != 0xA8:  # authObjects
            continue
        for t1, v1 in _tlv(val):  # Path ::= SEQUENCE
            if t1 != 0x30:
                continue
            for t2, v2 in _tlv(v1):
                if t2 == 0x04:
                    p = v2.hex()
                    paths.append(p if p.startswith("3f00") else df + p)
    return paths


def _record_payload(rec: bytes) -> bytes:
    # CardOS TLV records carry a 2-byte header (record number, length)
    if len(rec) >= 2 and rec[1] == len(rec) - 2 and rec[2:3] == b"\x30":
        return rec[2:]
    return rec


def repair_token(token_serial: str) -> bool:
    """Put the card's AODF into OpenSC's cache. True if a file was written."""
    if not _enabled:
        return False
    try:
        out = subprocess.run(["opensc-tool", "-f"], capture_output=True, text=True,
                             timeout=60).stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        log.info("opensc-tool failed: %r", e)
        return False
    files = _parse_dump(out)
    odf_path = next((p for p in files if p.endswith("5031") and len(p) > 4), None)
    if odf_path is None or files[odf_path][0] != "data":
        log.info("no ODF found in card dump")
        return False
    df = odf_path[:-4]
    wrote = False
    for aodf in _aodf_paths(files[odf_path][1], df):
        kind, content = files.get(aodf, (None, None))
        if kind == "records":
            payload = b"".join(_record_payload(r) for r in content)
        elif kind == "data":
            payload = content
        else:
            continue
        if not payload:
            continue
        name = _cache_name(token_serial, aodf)
        (OPENSC_CACHE / name).write_bytes(payload)
        log.info("wrote OpenSC cache file %s (%d bytes)", name, len(payload))
        wrote = True
    return wrote


def _cache_name(serial: str, path: str) -> str:
    rel = path[4:] if path.startswith("3f00") else path
    # Reuse the prefix OpenSC itself used for this card (serial_lastupdate_)
    for f in OPENSC_CACHE.iterdir():
        m = re.match(rf"^({re.escape(serial)}_[^_]+_)", f.name)
        if m:
            return m.group(1) + rel
    return f"{serial}_NODATE_{rel}"
