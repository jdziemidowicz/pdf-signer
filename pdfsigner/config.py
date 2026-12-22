"""Persistent user settings (~/.config/pdf-signer/config.json)."""

import json
import os
import stat
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "pdf-signer"
CONFIG_FILE = CONFIG_DIR / "config.json"

# Appearance modes for the visible signature
APPEARANCE_IMAGE_TEXT = "image+text"
APPEARANCE_IMAGE = "image"
APPEARANCE_TEXT = "text"


@dataclass
class Config:
    # Extra PKCS#11 modules added by the user (in addition to auto-detected ones)
    custom_modules: list[str] = field(default_factory=list)
    # Last used certificate, to preselect it next time
    last_module: str = ""
    last_token_serial: str = ""
    last_cert_id: str = ""  # hex
    # Visible signature
    image_path: str = ""  # empty = no image, the stamp shows text only
    appearance: str = APPEARANCE_IMAGE_TEXT
    show_date: bool = True
    # RFC 3161 timestamp server (empty = no timestamp)
    tsa_url: str = ""
    # Verify signatures online: EU Trusted List + OCSP/CRL revocation checks
    online_checks: bool = True
    # Embed long-term validation data (certificates, OCSP/CRL) when signing
    ltv: bool = True
    # Save the PIN in the desktop keyring after signing (last choice in the dialog)
    remember_pin: bool = False
    # Last used box size in PDF points, reused for click-to-place

    @classmethod
    def load(cls) -> "Config":
        try:
            data = json.loads(CONFIG_FILE.read_text())
        except (OSError, ValueError):
            return cls()
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        try:
            return cls(**known)
        except TypeError:
            return cls()

    def save(self) -> None:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        write_atomic(str(CONFIG_FILE), json.dumps(asdict(self), indent=2).encode())


def write_atomic(path: str, data: bytes) -> None:
    """Write data to path through a temporary file in the same directory.

    A failure never leaves a half-written file. The temporary file gets a
    new random name and is created exclusively (mkstemp), so a symlink or
    file someone planted in a shared directory can't redirect the write.
    An existing file keeps its permissions; a new one is private (0600).
    """
    path = os.path.abspath(path)
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except FileNotFoundError:
        mode = None
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path),
                               prefix="." + os.path.basename(path) + ".", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            if mode is not None:
                os.fchmod(f.fileno(), mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
