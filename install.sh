#!/bin/sh
# Installs PDF Signer for the current user (no root needed).
set -eu
SRC="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${XDG_DATA_HOME:-$HOME/.local/share}/pdf-signer"
BIN="$HOME/.local/bin/pdf-signer"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
ICONS="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps"

missing=""
python3 -c 'import gi; gi.require_version("Gtk","4.0"); gi.require_version("Adw","1")' 2>/dev/null \
  || missing="$missing python3-gi gir1.2-gtk-4.0 gir1.2-adw-1"
python3 -m venv --help >/dev/null 2>&1 || missing="$missing python3-venv"
if [ -n "$missing" ]; then
  echo "Missing system packages. Install them with:"
  echo "  sudo apt install$missing"
  exit 1
fi

echo "Installing to $PREFIX"
mkdir -p "$PREFIX" "$(dirname "$BIN")" "$APPS" "$ICONS"
[ -d "$PREFIX/venv" ] || python3 -m venv --system-site-packages "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --quiet --upgrade pip
"$PREFIX/venv/bin/pip" install --quiet --upgrade -r "$SRC/requirements.txt"
rm -rf "$PREFIX/pdfsigner"
cp -r "$SRC/pdfsigner" "$PREFIX/pdfsigner"
find "$PREFIX/pdfsigner" -name __pycache__ -prune -exec rm -rf {} +

# -I (isolated mode): without it, "python -c" imports modules from the current
# directory first, so a gi.py planted next to a PDF would run.
cat > "$BIN" <<EOS
#!/bin/sh
exec "$PREFIX/venv/bin/python" -I -c 'import sys; sys.path.insert(0, "$PREFIX"); from pdfsigner.app import main; sys.exit(main())' "\$@"
EOS
chmod +x "$BIN"
sed "s|@BIN@|$BIN|" "$SRC/pdf-signer.desktop" > "$APPS/pl.awk.pdfsigner.PdfSigner.desktop"
cp "$SRC/pdfsigner/data/icon.png" "$ICONS/pl.awk.pdfsigner.PdfSigner.png"
update-desktop-database "$APPS" 2>/dev/null || true
gtk-update-icon-cache -q "${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor" 2>/dev/null || true

echo "Done. Start “PDF Signer” from the app menu, or run: $BIN [file.pdf]"
if ! ls /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so >/dev/null 2>&1; then
  echo
  echo "Note: no OpenSC driver found. Unless your token vendor ships its own"
  echo "PKCS#11 driver, install it with: sudo apt install opensc pcscd"
fi
