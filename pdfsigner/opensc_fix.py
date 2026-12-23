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
_repair_files: set[str] = set()  # names of cache files written by repair_token()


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


def drop_card_data() -> None:
    """Delete what OpenSC cached from cards, keeping our repaired PIN
    directories. OpenSC names cache files by card serial, and cards of one kind
    can share it (EuroCert CardOS: "31"), so after a swap it could show the
    previous card's certificates for the new card. Call before looking for
    tokens."""
    if not _enabled:
        return
    try:
        for f in OPENSC_CACHE.iterdir():
            if f.is_file() and f.name not in _repair_files:
                f.unlink(missing_ok=True)
    except OSError as e:
        log.info("cannot clear the OpenSC cache: %r", e)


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


def _readers_with_card() -> list[str]:
    """Numbers of the readers that hold a card, from `opensc-tool -l`."""
    try:
        out = subprocess.run(["opensc-tool", "-l"], capture_output=True, text=True,
                             timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        log.info("opensc-tool -l failed: %r", e)
        return []
    return [m.group(1) for m in re.finditer(r"^\s*(\d+)\s+Yes\b", out, re.M)]


def _tokeninfo_serial(files) -> str | None:
    """The serial number in the card's PKCS#15 TokenInfo (EF 5032), as hex."""
    path = next((p for p in files if p.endswith("5032") and len(p) > 4), None)
    if path is None or files[path][0] != "data":
        return None
    for tag, val in _tlv(files[path][1]):
        if tag != 0x30:
            continue
        for t, v in _tlv(val):
            if t == 0x04:  # serialNumber OCTET STRING (after the version INTEGER)
                return v.hex()
        break
    return None


def _serial_matches(token_serial: str, card_serial: str | None) -> bool:
    if not card_serial or not token_serial:
        return False
    t, c = token_serial.lower(), card_serial.lower()
    if t == c:
        return True
    # OpenSC shows at most 16 characters of a longer TokenInfo serial (the end
    # of it in recent versions, the start in older ones).
    return len(c) > 16 and len(t) == 16 and (c.endswith(t) or c.startswith(t))


def _dump_card(token_serial: str):
    """`opensc-tool -f` output of the card with `token_serial`, parsed, and the
    card's full TokenInfo serial. Without -r opensc-tool reads the first
    reader, which with several readers can be another card."""
    readers = _readers_with_card()
    candidates = []
    for nr in readers or ["0"]:
        try:
            out = subprocess.run(["opensc-tool", "-r", nr, "-f"], capture_output=True,
                                 text=True, timeout=60).stdout
        except (OSError, subprocess.TimeoutExpired) as e:
            log.info("opensc-tool -r %s -f failed: %r", nr, e)
            continue
        files = _parse_dump(out)
        card_serial = _tokeninfo_serial(files)
        if _serial_matches(token_serial, card_serial):
            # Cards of one kind can share a serial (EuroCert CardOS: "31").
            # OpenSC names its cache files by serial, so such cards share
            # them anyway; the first one is as good as any.
            return files, card_serial
        candidates.append(files)
    # Only one card connected: it is the one, even if its serial couldn't be read
    if len(readers) <= 1 and len(candidates) == 1:
        return candidates[0], None
    log.info("no card with serial %s found in %d reader(s)", token_serial, len(readers))
    return None, None


def repair_token(token_serial: str) -> bool:
    """Put the card's AODF into OpenSC's cache. True if a file was written."""
    if not _enabled:
        return False
    files, card_serial = _dump_card(token_serial)
    if not files:
        return False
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
        if name is None:
            continue
        (OPENSC_CACHE / name).write_bytes(payload)
        _repair_files.add(name)
        log.info("wrote OpenSC cache file %s (%d bytes)", name, len(payload))
        wrote = True
    return wrote


def _cache_name(serial: str, path: str) -> str | None:
    # The serial and path come from the card: never let them leave the cache
    # directory. Real serials are alphanumeric; paths are hex from _aodf_paths.
    if not re.fullmatch(r"[0-9A-Za-z]+", serial or ""):
        log.info("unusual token serial %r; not writing an OpenSC cache file", serial)
        return None
    rel = path[4:] if path.startswith("3f00") else path
    if not re.fullmatch(r"[0-9a-f]+", rel):
        return None
    # Reuse the prefix OpenSC itself used for this card (serial_lastupdate_)
    for f in OPENSC_CACHE.iterdir():
        m = re.match(rf"^({re.escape(serial)}_[^_]+_)", f.name)
        if m:
            return m.group(1) + rel
    return f"{serial}_NODATE_{rel}"
