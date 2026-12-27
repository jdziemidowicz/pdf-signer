# PDF Signer

A small native Linux (GTK 4 / libadwaita) app that does one thing: put a
digital signature on a PDF using a certificate stored on a **USB token or
smart card**, with a visible stamp (signer name, date and your image) on the page,
much like "Sign with certificate" in Adobe Acrobat Reader.

- PAdES signatures (`ETSI.CAdES.detached`, SHA-256, or SHA-384 for
  P-384 and SHA-512 for P-521 keys), valid in Acrobat/Reader.
  RSA keys sign with PKCS#1 v1.5; turn on **Use RSA-PSS** in the signing
  dialog for RSA-PSS (for that signing only).
- Keys stay on the token. Signing goes through the token's PKCS#11 driver.
- Visible signature: text over a faded image, image only, or text only, with your own
  PNG/JPEG image (without one, the stamp shows text only). Names with diacritics (ą, ł, ż…) work.
- Existing signatures are preserved (incremental update), so a document can be
  signed by several people.
- Password-protected PDFs: the app asks for the password, and the signed file
  stays encrypted with the same passwords. If the author restricted changes,
  signing needs the permissions (owner) password. Passwords are never saved.
- Optional **Lock document** in the signing dialog (for that signing only), like
  Acrobat's "Lock document after signing": no changes or further signatures
  are allowed afterwards. A locked document opens with a notice and can't be
  signed again.
- Optional RFC 3161 timestamp server.
- Optional archival timestamp over the whole document (PAdES B-LTA, off by
  default). Acrobat Reader lists it as a separate entry.
- Long-term validation (LTV, on by default): CA certificates and OCSP/CRL
  responses are embedded when signing (PAdES B-LT with a timestamp server),
  so Acrobat Reader reports the signature as LTV enabled. Documents
  that are already signed can get the same data from the Signatures dialog.
- Supports PIN pad readers (protected authentication path).
- When a signed document opens, the banner says at a glance whether it was
  modified after signing or has an invalid signature (red), whether any
  signature is not a qualified electronic signature (orange), or that all are
  valid QES (green). QES needs online verification.
- Says when a document contains empty signature fields prepared by its author.
  This is information only: signing always adds a new field.
- Shows details of existing signatures (menu → Signatures…): format (PAdES
  or older PKCS#7), algorithm and padding scheme, integrity, changes after
  signing, signer certificate. With online verification (on by default,
  Preferences → Verification) it also trusts CAs on the EU Trusted List
  (eIDAS), says whether a signature is a qualified electronic signature (QES)
  and checks revocation through OCSP/CRL. This contacts ec.europa.eu, the
  national trusted list publishers and the issuers' OCSP/CRL servers; the
  trusted lists are cached for 24 hours.

## Install

```sh
sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1 gir1.2-secret-1 python3-venv pcscd
sudo apt install opensc      # driver for most tokens; or install your vendor's driver
./install.sh                 # per-user install into ~/.local, no root needed
```

Then start **PDF Signer** from the app menu, use "Open With" on a PDF in
the file manager, or run `pdf-signer file.pdf`.

To run from the source tree without installing, use `./run.sh [file.pdf]`.

## Usage

1. Open a PDF (button, Ctrl+O, or drag and drop).
2. Scroll to the page you want and **click** on it to drop a signature box,
   or **drag** to draw one. Drag the box to move it, drag its corner to
   resize it, press Delete or Esc to remove it and go back to the default
   size.
3. Press **Sign…** (Ctrl+S). Pick the certificate, enter the PIN and press
   **Sign**. The signature is added to the open file itself; earlier
   signatures in it stay valid.
4. The signed document is reopened so you can check the result.

Turn on **Remember PIN** in the signing dialog to keep the PIN in your
keyring (GNOME Passwords and Keys). It is saved after a successful signing,
per token and certificate, and filled in the next time you pick that
certificate. A PIN the token rejects is removed at once, so a stale PIN
never uses up your attempts; turn the switch off and sign to forget it.
The switch is hidden when `gir1.2-secret-1` isn't installed.

Signature appearance, the timestamp server and extra drivers are in
**Preferences** (Ctrl+,).

## Token drivers

The app looks for common PKCS#11 modules automatically: OpenSC, Certum
(proCertum CardManager / SmartSign), SafeNet eToken / IDPrime, YubiKey,
Bit4id, Gemalto, KIR Szafir, Encard, and modules registered with p11-kit.
If your token isn't found, add the vendor's `.so` file under
Preferences → Tokens.

A YubiKey works through OpenSC with its PIV function turned on
(`ykman config usb --enable PIV`, then plug it in again). Keys in slot 9a and
slot 9c (Digital Signature) can both be used; you enter the PIN once per
signature.

Troubleshooting: `pkcs11-tool --module /path/to/module.so -L` (from the
`opensc` package) should list your token. Make sure `pcscd` is running.
Run with `PDF_SIGNER_LOG=info pdf-signer` to see driver errors.

## Files

- Settings: `~/.config/pdf-signer/config.json`
- Font cache: `~/.cache/pdf-signer/` (DejaVu Sans converted to 1000 units/em,
  which pyHanko's font embedding requires)
- EU Trusted List cache: `~/.cache/pdf-signer/eutl/`

## Limitations

- PDFs encrypted to a recipient's certificate (instead of with a password) are
  not supported, and the app can't add encryption to a PDF.
- The archival timestamp chain (B-LTA) isn't renewed automatically.
- Revocation data embedded in a document (PAdES-LT/LTA) is used only once a
  certificate has expired and a trusted timestamp proves that the signature
  is older. Until then the current status is fetched online instead.
