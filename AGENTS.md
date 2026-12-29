# AGENTS.md

Notes for coding agents working on this repository. User-facing documentation
is in `README.md`.

## What this is

PDF Signer is a small native Linux app (GTK 4 + libadwaita, PyGObject) that
signs PDFs with a certificate on a USB token or smart card over PKCS#11 and
places a visible stamp (image and/or text) on the page. It also shows details
of signatures already in a document. Signing is the product: do not add
general PDF editing features.

## Layout

| File | Purpose |
| --- | --- |
| `pdfsigner/app.py` | `SignerApp` (Adw.Application) and `MainWindow`: header bar, banner, page viewer, actions and shortcuts, signing in a worker thread |
| `pdfsigner/viewer.py` | `PageView`, a custom Gtk.Widget that shows all pages in one scrolling column (rendering only the visible ones with PyMuPDF) and handles placing, moving and resizing the signature box |
| `pdfsigner/dialogs.py` | `SignDialog` (choose certificate and PIN; signs the open file in place), `PreferencesDialog`, `SignaturesDialog` (validation details) |
| `pdfsigner/pinstore.py` | Optional "Remember PIN": saves PINs in the desktop keyring through libsecret (`gir1.2-secret-1`) |
| `pdfsigner/signing.py` | Builds the stamp style and signs with pyHanko (`sign(SignRequest)`) |
| `pdfsigner/token.py` | PKCS#11 module discovery, token and certificate scanning, login, key lookup |
| `pdfsigner/opensc_fix.py` | Workaround for OpenSC's CardOS 5.3 PIN directory bug (see below) |
| `pdfsigner/verify.py` | Validates existing signatures; optional EU Trusted List, qualification and OCSP/CRL checks |
| `pdfsigner/encryption.py` | Unlocks password-protected PDFs for pyHanko (`open_reader()`) and checks the author's permissions (`may_sign()`) |
| `pdfsigner/keyinfo.py` | Key type, size and curve names shown in the sign dialog and signature details |
| `pdfsigner/config.py` | `Config` dataclass stored as JSON in `~/.config/pdf-signer/config.json` |
| `pdfsigner/data/` | App icon |
| `install.sh`, `run.sh`, `pdf-signer.desktop` | Per-user install, development launcher, desktop entry |

## Environment

- Python 3 with the *system* PyGObject (`gi`), GTK 4 and libadwaita. The venv
  must be created with `--system-site-packages`; `gi` is not installed from
  pip.
- Python dependencies are in `requirements.txt`: pyHanko with the `pkcs11`,
  `image-support`, `opentype`, `etsi` and `requests` extras, plus PyMuPDF
  (imported as `pymupdf`). The `etsi` extra (xsdata, signxml) is needed to
  parse EU trusted lists; aiohttp is used to fetch them. The `requests` extra
  is needed by pyHanko's timestamp client.
- Run from the tree: `./run.sh [file.pdf]` (creates `.venv` on first use) or
  `.venv/bin/python -m pdfsigner [file.pdf]`.
- `PDF_SIGNER_LOG=debug` (or `info`) turns on logging.

## Testing

There is no automated test suite. Verify changes by running the code:

- **Without hardware:** use SoftHSM2 (`libsofthsm2.so`) with a test token, a
  key pair and a self-signed certificate imported with the same CKA_ID. Call
  `token.scan_all([...module path...])`, then `signing.sign(SignRequest(...))`,
  then `verify.inspect(path, online=False)`. Cover a rotated page, a document
  that is already signed, a wrong PIN (must raise and leave no output file)
  and a token without `CKM_SHA256_RSA_PKCS` (raw mechanism path).
- **UI:** drive the app from a script with `GLib.timeout_add` steps and take
  window screenshots. Under GNOME Wayland set `GDK_BACKEND=x11` to get an X11
  window id for `import -window`.
- **Online verification:** needs network access and a document signed with an
  EU qualified certificate. A test signed with a self-signed certificate must
  still end up as "signer identity not verified".
- **Keyring:** test "Remember PIN" against a throwaway keyring, never the
  user's: run under `dbus-run-session` with `XDG_DATA_HOME` and
  `XDG_RUNTIME_DIR` in the scratch area and start
  `gnome-keyring-daemon --unlock --components=secrets` there.
- Byte-compile at least: `.venv/bin/python -m py_compile pdfsigner/*.py`.

## Pitfalls (read before changing the related code)

- **PyGObject boxed structs:** never chain `Graphene.Rect().init(...)` or
  `Gsk.RoundedRect().init_from_rect(...)`. The returned wrapper doesn't keep
  the temporary alive, so GTK reads freed memory. The result is garbage
  render-node bounds, pixman "Invalid rectangle" errors and a window that
  stops redrawing and scrolling. Use the `_rect`, `_rounded` and `_point`
  helpers in `viewer.py`.
- **Font widths:** pyHanko writes glyph widths in font units, which is only
  right for fonts with 1000 units per em. `signing.font_path()` converts
  DejaVu Sans to 1000 upm with fontTools and caches the result in
  `~/.cache/pdf-signer/`. Keep that conversion when changing fonts, or the
  stamp text comes out widely spaced. The conversion also strips TrueType
  hinting: the hinting programs keep 2048-unit values, and Acrobat on Windows
  runs them and draws the glyphs squashed and twice as tall. Linux viewers
  don't run hinting, so check with a hinting rasterizer (e.g. Pillow's
  `ImageFont.truetype` at 11–16 px) after touching font code. Bump the cache
  file name when the conversion changes.
- **Stamp preview:** `PageView` and `signing.build_stamp_style()` share the
  text, font size, leading, margin and image opacity (`stamp_lines()`,
  `stamp_font()` and the constants in `signing.py`). The rest of the layout
  exists in both, so change it together: shrinking the text to fit the width,
  and the image centred behind it. The text box needs `box_layout_rule` with
  zero margins: pyHanko's default adds 10 pt around the text and then shrinks
  everything into the box.
- **Raw RSA mechanism:** some cards (e.g. CardOS 5.3) don't support
  `CKM_SHA256_RSA_PKCS`. `token.use_raw_mechanism()` detects this, and the
  signer then hashes on the host and signs with `CKM_RSA_PKCS`.
  The same cards offer RSA-PSS only as raw `CKM_RSA_PKCS_PSS`, which pyHanko
  refuses, so `signing._PssSigner` hashes on the host for that case
  (`token.pss_raw_mechanism()` decides). PSS uses SHA-256, MGF1-SHA-256 and a
  32-byte salt (`signing._PSS_SHA256`).
- **Hash choice:** `token.signing_digest()` picks SHA-384 for 384-bit curves,
  SHA-512 for larger ones and SHA-256 otherwise. EdDSA fixes the hash in CMS
  (RFC 8419): SHA-512 for Ed25519, SHAKE256 for Ed448; pyHanko refuses any
  other. `use_raw_mechanism()` must check for the token mechanism
  with that same hash. SoftHSM supports Ed25519 and Ed448 keys for testing.
- **PIN for every signature:** some keys (YubiKey PIV slot 9c) have
  `CKA_ALWAYS_AUTHENTICATE` set and refuse to sign with `CKR_USER_NOT_LOGGED_IN`
  unless the PIN is sent again between C_SignInit and C_Sign.
  `token.needs_pin_per_signature()` detects this after login, and `sign()` then
  passes the PIN through pyHanko's `base_sign_kwargs`. The login comes first, so
  a wrong PIN still costs one attempt. Pin pad entry isn't covered:
  python-pkcs11 can't repeat the login without a PIN. SoftHSM enforces the
  attribute, so test with a key imported with it.
- **OpenSC and CardOS 5.3:** OpenSC 0.27 treats status 6282 on record reads of
  the AODF (PIN directory) as an error, so the token reports no user PIN
  (`CKR_USER_PIN_NOT_INITIALIZED`). `opensc_fix` points `OPENSC_CONF` at a
  private config with file caching, fills the cache from `opensc-tool -f`
  output and reinitialises the module. `setup_environment()` must run before
  any PKCS#11 module is loaded; `token.py` calls it on import.
  `opensc-tool` reads reader 0 unless given `-r`, so `repair_token()` dumps
  each reader with a card and uses the one whose TokenInfo serial matches.
- **Several readers / identifying a token:** never find a token again by slot
  id alone. Slot ids move between cards when readers are re-plugged, and a
  PIN sent to the wrong card counts as a failed attempt there. Serials don't
  identify a card either: EuroCert CardOS cards all report serial `31`, and
  OpenSC shows one card as several slots (one per PIN) with the same serial.
  `token._token_for()` matches label and serial, then requires that the token
  shows the chosen certificate, even if it is the only match (cards may be
  swapped after the scan), and uses the slot id only as a last resort.
  OpenSC's file cache is keyed by serial too, so `opensc_fix.drop_card_data()`
  must run before every `get_slots()` that leads to reading certificates.
- **Tokens without visible certificates:** a token that shows no certificate
  without a login is not listed, on purpose. Don't add a "log in to see
  certificates" entry: it is misleading for empty tokens.
- **YubiKey attestation certificates:** `libykcs11.so` also lists the
  certificates the YubiKey makes to vouch for its keys. They have the same
  CKA_ID and public key as the user's certificate, so signing with one would
  work but name the wrong signer. `token._is_attestation()` recognises them by
  Yubico's extensions; they are dropped before the CA check, or a YubiKey
  without user certificates would offer its attestation CA.
- **One token user at a time:** two threads using the same PKCS#11 module
  at once corrupt memory (segfaults, "malloc(): unaligned tcache chunk" with
  SoftHSM). `token.scan_all()` takes `token.token_lock`, and the signing
  worker holds it while signing; keep new token access behind it.
- **Shared certificate objects:** asn1crypto parses an object's fields the
  first time they are read, and that isn't thread-safe. Two threads reading
  the same certificate for the first time (the banner check and the
  Signatures dialog) fail with errors such as `KeyError: No field numbered 1`.
  Objects kept at module level must be parsed in full before they are shared
  (`verify.system_roots()` does it with `cert.native`). The in-memory trusted
  list cache (`verify.load_trusted_list()`, one hour) keeps pickled bytes and
  hands each caller its own copy.
- **Background scan:** `dialogs.TokenScanner` (one per window) starts a
  scan when a document is opened and keeps the result, so the sign dialog
  shows certificates at once. Refresh in the dialog rescans; an empty result
  or changed custom drivers also trigger a rescan.
- **Rotated pages:** placements are made in displayed coordinates and
  converted with the page's derotation and transformation matrices. The stamp
  is wrapped in a rotation matrix so it reads upright (see `_RotatedStamp` and
  `_rotating_style` in `signing.py`).
- **pyhanko-certvalidator and EU trusted lists:** trusted lists make issuing
  CAs, which aren't self-signed, into trust anchors. certvalidator then fails
  to build the path for CRL and OCSP responses signed by such an anchor.
  `verify._patch_non_root_anchor_revocation()` fixes this; without it,
  revocation of EU qualified certificates always comes back "could not be
  checked". Re-check whether it is still needed when upgrading pyHanko.
- **Linearized files:** a linearized ("Fast Web View") save has two xref
  sections, and pyHanko counts the first-page one as a later revision. A
  signature made in that save (Acrobat does this) then looks like partial
  coverage and "modified". `verify._patch_linearized_coverage()` accepts it
  when the signed bytes end exactly at the end of a later revision, and
  compares changes against that revision. Real changes are still reported.
- **Skipped object numbers:** pyHanko skips one object number in every
  revision it writes, and its diff analysis only accepts new objects numbered
  at or above the old `/Size`. Tools that fill the gaps (e.g. `pdfsig`) then
  made earlier signatures look "modified".
  `verify._patch_skipped_object_numbers()` accepts numbers that were never
  defined, freed or referred to. Keep the "referred to" check: defining an
  object that signed content already points to changes that content.
- **Repeated free entries:** some services (Autenti) list unused object numbers
  as free again in every save. pyHanko takes each one for a deleted object, so
  earlier signatures looked "modified". `verify._patch_repeated_free_entries()`
  ignores them only if the number had no object, in any generation, just before
  that save. Freeing an object in use must still be reported.
- **Tags for signature fields:** in tagged PDFs, iText adds a `/Form` structure
  element for each new signature field, plus `/Tabs` and `/StructParents` on
  the page. pyHanko has no rule for that. `verify._patch_signature_field_tags()`
  accepts it only if nothing but elements for new signature fields was added
  and all existing tags are unchanged. When touching it, check that edited tags
  (reordered kids, `/ActualText`, `/RoleMap`, redirected ParentTree entries) are
  still reported as modifications.
- **Names with non-text attributes:** asn1crypto fails with a `TypeError` on
  certificate names with e.g. `postalAddress` (company seals), which made the
  whole validation fail. `verify._patch_non_text_name_attributes()` fixes
  comparing and showing them.
- **Long-term validation:** `verify.ltv_context_factory()` builds contexts
  that trust the EU Trusted List *and* the system roots (via
  `AnyTrustManager`), because the signer and the TSA may be anchored
  differently. Use a fresh context per operation: pyHanko closes a context's
  HTTP sessions when its `asyncio.run` ends. `signing.sign()` calls
  `verify.check_ltv()` before embedding, so an untrusted certificate or a
  network problem gives a signature without LTV plus a note, not a failure.
  `check_ltv()` also returns the intermediate CAs of the validated path;
  they go into the CMS so the signature carries its chain (cards usually
  hold only the signer certificate). Without LTV nothing is fetched.
  The B-LTA document timestamp is opt-in (`archive_timestamp`): Acrobat shows
  it as a second signature entry. Without it the DSS still holds the TSA's
  certificates and revocation data, since pyHanko collects them before signing.
- **LTV status per signature:** a document's DSS may cover only some of its
  signatures, so `verify._missing_ltv()` looks for usable revocation data for
  each signer and timestamp certificate. It sets `ltv_missing`, which makes
  the Signatures dialog offer to add the data. Document timestamps never set
  it: the newest one normally has no data of its own.
- **VRI keys:** pyHanko's `add_validation_info()` hashes the signature's hex
  text instead of its bytes, so the VRI entry matches no signature.
  `verify._patch_vri_keys()` fixes the key. Re-check whether it is still
  needed when upgrading pyHanko. Never replace an existing entry: later
  signatures then show as "modified". `add_ltv()` adds only the data then.
- **Certificates in the CMS:** pyHanko adds the signing certificate to a
  set of ASN.1 objects that already contains it, so it ended up twice.
  `signing._Signer` (also the base of `_PssSigner`) leaves it out of
  `cert_registry`. `/Prop_Build` names the app and version. A certificate's
  `chain` holds only its issuers found on the token (`token._issuer_chain`),
  not every CA certificate stored there.
- **Locking:** "Lock document" signs with a field lock `/Action /All` and
  DocMDP `/P 1` (as Acrobat does), and `docmdp_permissions=NO_CHANGES` so
  pyHanko doesn't warn. PAdES still allows the DSS and document timestamps
  after it, so LTV works. `verify.locking_signer()` finds such signatures and
  certification signatures with P=1; the window then disables placing and
  signing, and `signing.sign()` refuses before logging in.
- **Banner summary:** opening a signed document runs `verify.inspect()` in a
  thread (online if enabled) and `app.signature_summary()` turns the result
  into the banner text and a `sig-error`/`sig-warning`/`sig-ok` style.
  `SignatureInfo.qes` is None when qualification wasn't assessed (offline, or
  the trusted list failed to load); only claim "not QES" when it was. Green
  needs verdict OK for every signature, not just `qes`. A
  `_check_id` drops results for a document that is no longer open.
- **Revocation verdicts:** validation is soft-fail, so "trusted" doesn't mean
  revocation was checked, and responses in the context may be for another
  certificate. `verify._revocation_problem()` revalidates the path hard-fail
  with the fetched data before "Not revoked" is claimed. A revocation found
  with one trust source is final; don't let the next source overwrite it.
  All validation contexts of one `inspect()` call share their fetchers
  (`verify._SharedFetcherBackend`, through `_timing_args()`), so each OCSP
  or CRL request is made once. Each context still closes the HTTP session at
  the end of its `asyncio.run`, as a session belongs to its event loop.
- **One copy of the document:** `MainWindow.open_file()` reads the file once
  into `self.data`; viewing, the banner, the Signatures dialog, signing and
  adding LTV data all use those bytes. Don't read the path again: another
  program may have replaced the file, and the user would sign something they
  haven't seen. `config.check_unchanged()` refuses to sign or save over a file
  that changed.
- **Encrypted documents:** pyHanko reads no signatures until the reader is
  unlocked, even when the file opens without a password. Always get readers from
  `encryption.open_reader(data, password)`, never `PdfFileReader(...)`, and pass
  the password along with `data`. It is kept in memory only (`MainWindow.password`);
  never log or save it. The app adds a new signature field, which needs
  permission bits 4 and 6 (ISO 32000-2, table 22) or the owner password; pyHanko
  enforces neither, so `encryption.may_sign()` does, and `signing.sign()` checks
  it before logging in. Adding LTV data isn't restricted.
  `_patch_direct_encrypt_dict()` lets pyHanko update files with the
  encryption dictionary directly in the trailer (MuPDF writes these). Test
  with files made by qpdf (RC4, AES-128, AES-256) and by MuPDF.
- **Expired certificates:** `verify._validate_signature()` first validates
  as of now. Only if a certificate in the chain has expired does it validate
  again as of a time proven by a *trusted* timestamp (`_Past`): the
  signature's own, or a later document timestamp that covers it. Never use the
  signer's claimed time for this. Without a proven time, `_claimed_status()`
  does validate as of the claimed time, but only to say in the qualification
  text and headline what the signature would be (`qes_unproven`). `qes` stays
  None then and the verdict a warning, never green. Document timestamps are checked newest first
  (`_doc_timestamp_statuses`), each one vouching for older ones whose
  certificates have expired. Revocation then comes only from the document's
  DSS, ignoring answers issued after the certificate expired (CAs may drop
  expired certificates). Inconclusive data makes the revocation status
  unknown (a warning), not the chain untrusted.
- **Signing time:** anyone can make a timestamp with any date. Use a
  timestamp's time (shown as the signing time, or as the moment for the
  qualification check) only if it is valid, intact and trusted; otherwise the
  verdict is a warning and qualification is assessed as of now.
- **Qualification:** pyHanko only assesses qualification in its AdES
  validation flow, so `verify.py` calls `QualificationAssessor` on the
  validation path itself.
- **Qualified timestamps:** trusted lists often name the CA that issues the
  timestamp certificates (`TSA/QTST`), and pyHanko's `TSPTrustManager` never
  offers those as issuers, so use `verify._tl_trust_manager()` wherever
  timestamps are validated. It trusts such a CA only for certificates with the
  timeStamping EKU. `verify._timestamp_qualified()` looks for a QTST service
  valid at the timestamp's time, not for QcStatements. The TSA may be in
  another country than the signer: load its trusted list too (for signing,
  `ltv_context_factory(timestamper=...)` asks the server for its certificates).
- **Noise:** `verify.py` silences pyHanko's validation and diff-analysis
  loggers (they log tracebacks for normal outcomes such as untrusted
  certificates). `__init__.py` filters the `cryptography` DSA deprecation
  warning that pyHanko triggers. Keep those filters narrow.
- GTK 4.24 on Wayland prints `gdk_frame_timings_presented()` warnings. They
  come from GTK, not this code.

## Conventions

- Long or blocking work (token scans, signing, validation, network) runs in a
  `threading.Thread`, and results go back to the UI with `GLib.idle_add`.
  Never touch widgets from a worker thread.
- Output files are written with `config.write_atomic()`: a temporary file
  from `mkstemp` in the same directory (never a predictable name, which a
  planted symlink could redirect), moved into place with
  `os.replace`; a failed signing must not leave a partial file.
- Signatures are added as incremental updates, so existing signatures stay
  valid.
- UI text is plain English, in sentence case, and says what happened and what
  to do. Map exceptions to readable messages in `dialogs.friendly_error`.
- New settings go into `Config` with a default, so old config files still
  load.

## Privacy

- Never commit PDFs (`.gitignore` excludes `*.pdf`). Real signed documents
  contain the signer's certificate, and Polish qualified certificates carry
  the PESEL number (`PNOPL-…`) in the subject.
- Don't send certificate subjects, document contents or personal data to
  outside services. Online verification may only contact the EU trusted list
  publishers and the OCSP, CRL and timestamp URLs named in the certificates
  or configured by the user. Those URLs come from whoever made the PDF, so
  `verify.public_only_session()` refuses connections to anything but public
  addresses (loopback, private, link-local, CGNAT and the like are blocked,
  checked on the address actually connected to, so redirects and DNS are
  covered). `verify._patch_fetcher_sessions()` makes pyhanko-certvalidator's
  issuer, OCSP and CRL fetchers use it, and the trusted list download uses it
  too. The TSA client (requests) is not restricted: its URL is the user's.
