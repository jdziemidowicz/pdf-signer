"""Sign dialog and preferences."""

from __future__ import annotations

import os
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk

from . import pinstore
from . import token as tok
from .config import APPEARANCE_IMAGE, APPEARANCE_IMAGE_TEXT, APPEARANCE_TEXT, Config

APPEARANCES = [
    (APPEARANCE_IMAGE_TEXT, "Image and text"),
    (APPEARANCE_IMAGE, "Image only"),
    (APPEARANCE_TEXT, "Text only"),
]


def _filter(name: str, mimes=(), patterns=()) -> Gtk.FileFilter:
    f = Gtk.FileFilter()
    f.set_name(name)
    for m in mimes:
        f.add_mime_type(m)
    for p in patterns:
        f.add_pattern(p)
    return f


def _filters(*filters) -> Gio.ListStore:
    store = Gio.ListStore.new(Gtk.FileFilter)
    for f in filters:
        store.append(f)
    return store


def show_error(parent, heading: str, body: str):
    dlg = Adw.AlertDialog.new(heading, body)
    dlg.add_response("ok", "OK")
    dlg.present(parent)


def ask_password(parent, heading: str, body: str, on_password):
    """Ask for a document's password; on_password(text) unless cancelled."""
    dlg = Adw.AlertDialog.new(heading, body)
    group = Adw.PreferencesGroup()
    row = Adw.PasswordEntryRow(title="Password", activates_default=True)
    group.add(row)
    dlg.set_extra_child(group)
    dlg.add_response("cancel", "Cancel")
    dlg.add_response("unlock", "Unlock")
    dlg.set_response_appearance("unlock", Adw.ResponseAppearance.SUGGESTED)
    dlg.set_response_enabled("unlock", False)
    dlg.set_default_response("unlock")
    dlg.set_close_response("cancel")
    dlg.set_focus(row)
    row.connect("changed", lambda *_: dlg.set_response_enabled("unlock", bool(row.get_text())))
    dlg.connect("response", lambda _d, response:
                on_password(row.get_text()) if response == "unlock" else None)
    dlg.present(parent)


def friendly_error(exc: BaseException) -> str:
    name = type(exc).__name__
    messages = {
        "PinIncorrect": "The PIN is incorrect. Note that the token locks after several wrong attempts.",
        "PinLocked": "The PIN is locked. Unblock the token with its management software.",
        "PinExpired": "The PIN has expired. Change it with the token's management software.",
        "PinLenRange": "The PIN has an invalid length.",
        "TokenNotPresent": "The token was removed. Plug it in and try again.",
        "DeviceRemoved": "The token was removed. Plug it in and try again.",
        "UserNotLoggedIn": "Login to the token failed. Check the PIN.",
        "FunctionCancelled": "The operation was cancelled on the reader.",
    }
    if name in messages:
        return messages[name]
    text = str(exc) or name
    return text


class TokenScanner:
    """Scans tokens in the background and keeps the last result, so the sign
    dialog can show the certificates at once. Callbacks run on the UI thread
    with (entries, errors, modules)."""

    def __init__(self, config: Config):
        self.config = config
        self.result: tuple | None = None
        self._result_for: list[str] = []  # custom modules the result was scanned with
        self.running = False
        self._waiters: list = []

    def start(self):
        """Rescan in the background, unless a scan is already running."""
        if self.running:
            return
        self.running = True
        custom = list(self.config.custom_modules)

        def work():
            modules: list[str] = []
            try:
                modules = tok.detect_modules(custom)
                entries, errors = tok.scan_all(modules)
            except Exception as e:  # pragma: no cover - defensive
                entries, errors = [], [repr(e)]
            GLib.idle_add(self._done, entries, errors, modules, custom)

        threading.Thread(target=work, daemon=True).start()

    def _done(self, entries, errors, modules, custom):
        self.running = False
        self.result, self._result_for = (entries, errors, modules), custom
        waiters, self._waiters = self._waiters, []
        if waiters and custom != self.config.custom_modules:
            # Drivers were changed in Preferences during the scan
            self._waiters = waiters
            self.start()
            return False
        for cb in waiters:
            cb(*self.result)
        return False

    def get(self, callback, fresh=False):
        """Call back with the last result, or after a scan. A result without
        certificates is not reused: the user has probably just plugged in a
        token."""
        if (not fresh and not self.running and self.result and self.result[0]
                and self._result_for == self.config.custom_modules):
            GLib.idle_add(callback, *self.result)  # after the dialog is shown
            return
        self._waiters.append(callback)
        self.start()  # no-op while a scan runs: its result is fresh enough

    def cancel(self, callback):
        if callback in self._waiters:
            self._waiters.remove(callback)


class SignDialog(Adw.Dialog):
    """Pick certificate and enter PIN; the open file is then signed in place.
    Calls on_sign(entry, pin, remember, pin_saved, pss, lock):
    `remember` asks to keep the PIN in the keyring after a successful signing
    (False: forget it), `pin_saved` says the PIN came from the keyring."""

    def __init__(self, config: Config, on_sign, scanner: TokenScanner):
        # Grow with the content (spinner, then the certificate list); the
        # scrolled window below scrolls only when the window is too short.
        super().__init__(title="Sign Document", follows_content_size=True)
        self.config = config
        self.scanner = scanner
        self.on_sign = on_sign
        self.entries: list[tok.CertEntry] = []
        self.selected: tok.CertEntry | None = None
        self._pin_saved = False  # the PIN field holds the keyring's PIN
        self._filling_pin = False

        view = Adw.ToolbarView()
        header = Adw.HeaderBar(show_end_title_buttons=False, show_start_title_buttons=False)
        cancel = Gtk.Button(label="Cancel")
        cancel.connect("clicked", lambda *_: self.close())
        header.pack_start(cancel)
        self.sign_btn = Gtk.Button(label="Sign", sensitive=False)
        self.sign_btn.add_css_class("suggested-action")
        self.sign_btn.connect("clicked", self._on_sign_clicked)
        header.pack_end(self.sign_btn)
        view.add_top_bar(header)

        # Not an Adw.PreferencesPage: its scrolled window doesn't report its
        # content's height, so the dialog would open short and scroll.
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=24,
                       margin_top=24, margin_bottom=24, margin_start=12, margin_end=12)
        self.scroller = Gtk.ScrolledWindow(
            hscrollbar_policy=Gtk.PolicyType.NEVER, propagate_natural_height=True,
            width_request=560, child=page)
        view.set_content(self.scroller)
        self.set_child(view)

        # Certificates
        self.cert_group = Adw.PreferencesGroup(title="Certificate")
        self.refresh_btn = refresh = Gtk.Button(
            icon_name="view-refresh-symbolic", valign=Gtk.Align.CENTER,
            tooltip_text="Rescan tokens")
        refresh.add_css_class("flat")
        refresh.connect("clicked", lambda *_: self.scan(fresh=True))
        self.cert_group.set_header_suffix(refresh)
        page.append(self.cert_group)
        self.cert_rows: list[Gtk.Widget] = []

        # PIN
        auth = Adw.PreferencesGroup()
        self.pin_row = Adw.PasswordEntryRow(title="PIN")
        self.pin_row.connect("entry-activated", self._on_sign_clicked)
        self.pin_row.connect("changed", self._on_pin_changed)
        auth.add(self.pin_row)
        self.remember_row = Adw.SwitchRow(
            title="Remember PIN", subtitle="Kept in your keyring (Passwords and Keys)",
            active=config.remember_pin, visible=pinstore.available())
        auth.add(self.remember_row)
        # Not saved either: locking is a choice for one document.
        self.lock_row = Adw.SwitchRow(
            title="Lock document",
            subtitle="No changes or further signatures are allowed after this signature")
        auth.add(self.lock_row)
        # Not saved: RSA PKCS#1 v1.5 stays the default for every signing.
        self.pss_row = Adw.SwitchRow(
            title="Use RSA-PSS",
            subtitle="Newer RSA padding. Leave off unless RSA-PSS is required")
        auth.add(self.pss_row)
        self.pin_hint = Gtk.Label(xalign=0, wrap=True, visible=False, margin_top=6)
        self.pin_hint.add_css_class("dim-label")
        auth.add(self.pin_hint)
        page.append(auth)

        self.connect("closed", lambda *_: self.scanner.cancel(self._scan_done))
        self.scan()

    # ----- token scanning --------------------------------------------------

    def _set_cert_rows(self, rows):
        for r in self.cert_rows:
            self.cert_group.remove(r)
        self.cert_rows = rows
        for r in rows:
            self.cert_group.add(r)

    def scan(self, fresh=False):
        if not self.refresh_btn.get_sensitive():
            return  # waiting for a scan already
        self.refresh_btn.set_sensitive(False)
        spinner_row = Adw.ActionRow(title="Looking for tokens…")
        spinner_row.add_prefix(Adw.Spinner())
        self._set_cert_rows([spinner_row])
        self.selected = None
        self._update_sensitive()
        self.scanner.get(self._scan_done, fresh=fresh)

    def _scan_done(self, entries, errors, modules):
        self.refresh_btn.set_sensitive(True)
        # Expired (or not yet valid) certificates can't sign: don't offer them.
        entries = [e for e in entries if not e.expired]
        self.entries = entries
        self.selected = None
        if not entries:
            if not modules:
                msg = ("No PKCS#11 driver found. Install your token's driver "
                       "(e.g. the “opensc” package or the vendor's software), "
                       "or add its .so module in Preferences.")
            else:
                msg = "No token with a valid certificate found. Plug in your USB token and press refresh."
            row = Adw.ActionRow(title="No certificates", subtitle=msg, subtitle_lines=4)
            row.add_prefix(Gtk.Image(icon_name="dialog-warning-symbolic"))
            self._set_cert_rows([row])  # driver errors are only logged
            self._update_sensitive()
            return False

        # Name the token by serial too when two connected tokens share a label
        serials: dict[str, set[str]] = {}
        for e in entries:
            serials.setdefault(e.token_label, set()).add(e.token_serial)

        def token_name(e):
            if len(serials[e.token_label]) > 1 and e.token_serial:
                return f"{e.token_label} (serial {e.token_serial})"
            return e.token_label

        rows, group, preselect = [], None, None
        last = (self.config.last_module, self.config.last_token_serial, self.config.last_cert_id)
        for e in entries:
            title = e.subject_name or e.cert_label or "Certificate"
            bits = []
            if e.key_type:
                bits.append(f"{e.key_type} key")
            if e.issuer_name:
                bits.append(f"{'issued' if bits else 'Issued'} by {e.issuer_name}")
            if e.not_after:
                bits.append(f"valid until {e.not_after:%Y-%m-%d}")
            bits.append(f"on {token_name(e)}")
            # One card may show up through several drivers, so name the driver
            subtitle = f"{', '.join(bits)}\nDriver: {os.path.basename(e.module)}"
            row = Adw.ActionRow(title=GLib.markup_escape_text(title),
                                subtitle=GLib.markup_escape_text(subtitle), subtitle_lines=4,
                                tooltip_text=e.module)
            check = Gtk.CheckButton(valign=Gtk.Align.CENTER)
            if group is None:
                group = check
            else:
                check.set_group(group)
            check.connect("toggled", self._on_cert_toggled, e)
            row.add_prefix(check)
            row.set_activatable_widget(check)
            if e.non_repudiation:
                tag = Gtk.Label(label="Signing", valign=Gtk.Align.CENTER,
                                tooltip_text="Certificate intended for electronic signatures "
                                             "(non-repudiation)")
                tag.add_css_class("dim-label")
                row.add_suffix(tag)
            rows.append(row)
            if e.key() == last:
                preselect = check
        self._set_cert_rows(rows)
        (preselect or group).set_active(True)
        self.pin_row.grab_focus()
        return False

    def _on_cert_toggled(self, check, entry):
        if not check.get_active():
            return
        self.selected = entry
        if self._pin_saved:  # don't carry one token's saved PIN over to another
            self._set_pin("", saved=False)
        self.remember_row.set_visible(pinstore.available() and not entry.protected_auth)
        # RSA-PSS only applies to RSA keys
        self.pss_row.set_visible(entry.cert.public_key.algorithm == "rsa")
        if entry.protected_auth:
            self.pin_hint.set_label("This reader has a PIN pad: leave the PIN empty and "
                                    "enter it on the reader when asked.")
            self.pin_hint.set_visible(True)
        else:
            self.pin_hint.set_visible(False)
            pinstore.lookup(entry, lambda pin: self._on_saved_pin(entry, pin))
        self._update_sensitive()

    def _on_saved_pin(self, entry, pin):
        # Only if the user hasn't moved on or started typing meanwhile
        if pin and entry is self.selected and not self.pin_row.get_text():
            self._set_pin(pin, saved=True)
            self.remember_row.set_active(True)
            self.pin_hint.set_label("Using the PIN saved in your keyring.")
            self.pin_hint.set_visible(True)

    def _set_pin(self, text, saved):
        self._filling_pin = True
        self.pin_row.set_text(text)
        self._filling_pin = False
        self._pin_saved = saved
        if not saved and not (self.selected and self.selected.protected_auth):
            self.pin_hint.set_visible(False)

    def _on_pin_changed(self, *_):
        if not self._filling_pin and self._pin_saved:
            self._pin_saved = False  # typed over the saved PIN
            self.pin_hint.set_visible(False)
        self._update_sensitive()

    def _update_sensitive(self):
        ok = self.selected is not None and (
            bool(self.pin_row.get_text()) or self.selected.protected_auth)
        self.sign_btn.set_sensitive(ok)

    # ----- signing ----------------------------------------------------------

    def _on_sign_clicked(self, *_):
        if not self.sign_btn.get_sensitive():
            return
        self._start_signing()

    def _start_signing(self):
        e = self.selected
        if e is None:
            return
        self.config.last_module = e.module
        self.config.last_token_serial = e.token_serial
        self.config.last_cert_id = e.cert_id.hex()
        remember = self.remember_row.get_visible() and self.remember_row.get_active()
        if self.remember_row.get_visible():
            self.config.remember_pin = self.remember_row.get_active()
        self.config.save()
        pin = self.pin_row.get_text() or None
        self.close()
        pss = self.pss_row.get_visible() and self.pss_row.get_active()
        self.on_sign(e, pin, remember, self._pin_saved, pss, self.lock_row.get_active())


class PreferencesDialog(Adw.PreferencesDialog):
    def __init__(self, config: Config, on_changed):
        super().__init__(title="Preferences")
        self.config = config
        self.on_changed = on_changed

        page = Adw.PreferencesPage(title="Signature", icon_name="document-edit-symbolic")
        self.add(page)

        look = Adw.PreferencesGroup(title="Appearance",
                                    description="How the signature looks on the page")
        page.add(look)
        self.mode_row = Adw.ComboRow(title="Show",
                                     model=Gtk.StringList.new([t for _, t in APPEARANCES]))
        keys = [k for k, _ in APPEARANCES]
        self.mode_row.set_selected(keys.index(config.appearance) if config.appearance in keys else 0)
        self.mode_row.connect("notify::selected", self._on_mode)
        look.add(self.mode_row)

        self.image_row = Adw.ActionRow(title="Image")
        choose = Gtk.Button(label="Choose…", valign=Gtk.Align.CENTER)
        choose.connect("clicked", self._on_choose_image)
        self.remove_image_btn = reset = Gtk.Button(
            icon_name="edit-delete-symbolic", valign=Gtk.Align.CENTER,
            tooltip_text="Don't use an image")
        reset.add_css_class("flat")
        reset.connect("clicked", self._on_reset_image)
        self.image_row.add_suffix(choose)
        self.image_row.add_suffix(reset)
        self._update_image_subtitle()
        look.add(self.image_row)

        self.date_row = Adw.SwitchRow(title="Show date and time", active=config.show_date)
        self.date_row.connect("notify::active", self._on_date)
        look.add(self.date_row)

        ts = Adw.PreferencesGroup(
            title="Timestamp and long-term validation",
            description="Optional RFC 3161 timestamp server. A trusted timestamp proves "
                        "when the document was signed (e.g. "
                        "http://timestamp.sectigo.com/qualified, an EU qualified service).")
        page.add(ts)
        self.tsa_row = Adw.EntryRow(title="Timestamp server URL", text=config.tsa_url,
                                    show_apply_button=True)
        self.tsa_row.connect("apply", self._on_tsa)
        ts.add(self.tsa_row)
        self.ltv_row = Adw.SwitchRow(
            title="Long-term validation (LTV)",
            subtitle="Embed the CA certificates and OCSP/CRL responses. With a timestamp "
                     "server, the signature then stays verifiable after the certificate "
                     "expires. Contacts the certificate issuer's servers when signing.",
            active=config.ltv)
        self.ltv_row.connect("notify::active", self._on_ltv)
        ts.add(self.ltv_row)
        self.archive_row = Adw.SwitchRow(
            title="Archival timestamp",
            subtitle="Also timestamp the whole document with its validation data (PAdES "
                     "B-LTA), for documents kept for many years. Acrobat lists it as a "
                     "separate entry. Needs a timestamp server and long-term validation.",
            active=config.archive_timestamp)
        self.archive_row.connect("notify::active", self._on_archive)
        ts.add(self.archive_row)
        self._update_archive_row()

        ver = Adw.PreferencesGroup(title="Verification",
                                   description="How existing signatures are checked")
        page.add(ver)
        self.online_row = Adw.SwitchRow(
            title="Online verification",
            subtitle="Use the EU Trusted List (eIDAS) and check whether certificates were "
                     "revoked. Contacts ec.europa.eu, the national trusted list publisher "
                     "and the certificate issuer's OCSP/CRL servers.",
            active=config.online_checks)
        self.online_row.connect("notify::active", self._on_online)
        ver.add(self.online_row)

        tpage = Adw.PreferencesPage(title="Tokens", icon_name="security-high-symbolic")
        self.add(tpage)
        self.mod_group = Adw.PreferencesGroup(
            title="PKCS#11 drivers",
            description="Drivers (.so modules) used to talk to USB tokens and smart cards. "
                        "Common ones are detected automatically; add your vendor's module "
                        "if your token is not found.")
        add = Gtk.Button(icon_name="list-add-symbolic", valign=Gtk.Align.CENTER,
                         tooltip_text="Add driver module")
        add.add_css_class("flat")
        add.connect("clicked", self._on_add_module)
        self.mod_group.set_header_suffix(add)
        tpage.add(self.mod_group)
        self._mod_rows = []
        self._fill_modules()

    def _changed(self):
        self.config.save()
        self.on_changed()

    def _update_image_subtitle(self):
        self.image_row.set_subtitle(
            GLib.markup_escape_text(self.config.image_path or "None, the stamp shows text only"))
        self.image_row.set_sensitive(self.config.appearance != APPEARANCE_TEXT)
        self.remove_image_btn.set_visible(bool(self.config.image_path))

    def _on_mode(self, row, _):
        self.config.appearance = APPEARANCES[row.get_selected()][0]
        self._update_image_subtitle()
        self._changed()

    def _on_date(self, row, _):
        self.config.show_date = row.get_active()
        self._changed()

    def _on_ltv(self, row, _):
        self.config.ltv = row.get_active()
        self._update_archive_row()
        self._changed()

    def _on_archive(self, row, _):
        self.config.archive_timestamp = row.get_active()
        self._changed()

    def _update_archive_row(self):
        self.archive_row.set_sensitive(self.config.ltv and bool(self.config.tsa_url))

    def _on_online(self, row, _):
        self.config.online_checks = row.get_active()
        self._changed()

    def _on_tsa(self, row):
        self.config.tsa_url = row.get_text().strip()
        self._update_archive_row()
        self._changed()

    def _on_choose_image(self, *_):
        dlg = Gtk.FileDialog(title="Choose Signature Image")
        dlg.set_filters(_filters(_filter("Images", ["image/png", "image/jpeg"],
                                         ["*.png", "*.jpg", "*.jpeg"])))

        def done(d, res):
            try:
                f = d.open_finish(res)
            except GLib.Error:
                return
            if f and f.get_path():
                try:
                    from PIL import Image
                    Image.open(f.get_path()).verify()
                except Exception as e:
                    show_error(self, "Unsupported image", str(e))
                    return
                self.config.image_path = f.get_path()
                self._update_image_subtitle()
                self._changed()

        dlg.open(self.get_root(), None, done)

    def _on_reset_image(self, *_):
        self.config.image_path = ""
        self._update_image_subtitle()
        self._changed()

    def _fill_modules(self):
        for r in self._mod_rows:
            self.mod_group.remove(r)
        self._mod_rows = []
        detected = tok.detect_modules(self.config.custom_modules)
        if not detected:
            row = Adw.ActionRow(title="No drivers found",
                                subtitle="Install OpenSC (sudo apt install opensc) or your "
                                         "token vendor's software.", subtitle_lines=3)
            self.mod_group.add(row)
            self._mod_rows.append(row)
        for path in detected:
            custom = path in self.config.custom_modules
            row = Adw.ActionRow(title=os.path.basename(path),
                                subtitle=GLib.markup_escape_text(
                                    path + ("" if custom else "  (auto-detected)")))
            if custom:
                rm = Gtk.Button(icon_name="user-trash-symbolic", valign=Gtk.Align.CENTER,
                                tooltip_text="Remove")
                rm.add_css_class("flat")
                rm.connect("clicked", self._on_remove_module, path)
                row.add_suffix(rm)
            self.mod_group.add(row)
            self._mod_rows.append(row)

    def _on_add_module(self, *_):
        dlg = Gtk.FileDialog(title="Choose PKCS#11 Module")
        dlg.set_initial_folder(Gio.File.new_for_path("/usr/lib"))
        dlg.set_filters(_filters(_filter("PKCS#11 modules", patterns=["*.so", "*.so.*"])))

        def done(d, res):
            try:
                f = d.open_finish(res)
            except GLib.Error:
                return
            path = f.get_path() if f else None
            if path and path not in self.config.custom_modules:
                self.config.custom_modules.append(path)
                self._fill_modules()
                self._changed()

        dlg.open(self.get_root(), None, done)

    def _on_remove_module(self, _btn, path):
        if path in self.config.custom_modules:
            self.config.custom_modules.remove(path)
            self._fill_modules()
            self._changed()


_VERDICT_ICON = {
    "ok": ("object-select-symbolic", "success"),
    "warning": ("dialog-warning-symbolic", "warning"),
    "error": ("dialog-error-symbolic", "error"),
}


def _prop_row(title: str, value: str, lines: int = 0) -> Adw.ActionRow:
    row = Adw.ActionRow(title=GLib.markup_escape_text(title),
                        subtitle=GLib.markup_escape_text(value),
                        subtitle_selectable=True, subtitle_lines=lines)
    row.add_css_class("property")
    return row


def _fmt_time(dt) -> str:
    if dt is None:
        return "Unknown"
    try:
        return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    except Exception:
        return str(dt)


class SignaturesDialog(Adw.Dialog):
    """Lists signatures in a PDF with validation details.

    on_show(page, rect) is called for “Show on page”."""

    def __init__(self, path: str, data: bytes, on_show, online: bool = False,
                 on_ltv_added=None, password: str | None = None):
        super().__init__(title="Signatures", content_width=640, content_height=720)
        self.on_show = on_show
        self.path = path
        self.data = data  # the document as shown in the window
        self.password = password  # opens it, if it is encrypted
        self.online = online
        self.on_ltv_added = on_ltv_added
        view = Adw.ToolbarView()
        view.add_top_bar(Adw.HeaderBar())
        self.stack = Gtk.Stack()
        loading = Adw.StatusPage(
            title="Checking signatures…",
            description=("Downloading the EU Trusted List and checking revocation status"
                         if online else ""))
        loading.set_child(Adw.Spinner(width_request=32, height_request=32))
        self.stack.add_named(loading, "loading")
        self.page = Adw.PreferencesPage()
        self.stack.add_named(self.page, "list")
        view.set_content(self.stack)
        self.set_child(view)

        def work():
            from . import verify
            try:
                result, err = verify.inspect(path, online=online, data=data,
                                             password=password), None
            except Exception as e:
                result, err = None, e
            GLib.idle_add(self._done, result, err)

        threading.Thread(target=work, daemon=True).start()

    def _done(self, result, err):
        if err is not None:
            self.stack.add_named(Adw.StatusPage(icon_name="dialog-error-symbolic",
                                                title="Cannot read signatures",
                                                description=GLib.markup_escape_text(str(err))),
                                 "error")
            self.stack.set_visible_child_name("error")
            return False
        sigs = result.signatures
        if not sigs:
            self.stack.add_named(Adw.StatusPage(icon_name="document-edit-symbolic",
                                                title="No signatures",
                                                description="This document isn't signed."),
                                 "empty")
            self.stack.set_visible_child_name("empty")
            return False

        for n, s in enumerate(sigs, 1):
            self.page.add(self._group(n, s))
        if result.online:
            text = ("Checked online: trust is based on the EU Trusted List and this "
                    "computer's root certificates; revocation was checked with the "
                    "issuers' OCSP/CRL services.")
            if result.trusted_list:
                text += " " + result.trusted_list
        else:
            text = ("Checked offline: certificate revocation (OCSP/CRL) is not checked, and "
                    "trust is based on this computer's root certificates. Turn on online "
                    "verification in Preferences to use the EU Trusted List.")
        if (self.online and self.on_ltv_added is not None
                and any(x.ltv_missing for x in sigs if x.verdict != "error")):
            self.page.add(self._ltv_group())
        note = Adw.PreferencesGroup(description=GLib.markup_escape_text(text))
        self.page.add(note)
        self.stack.set_visible_child_name("list")
        return False

    def _ltv_group(self) -> Adw.PreferencesGroup:
        g = Adw.PreferencesGroup(
            title="Long-term validation",
            description="Validation data is missing for at least one signature, so Acrobat "
                        "Reader may report it as “not LTV enabled”. Adding it downloads the "
                        "certificates and OCSP/CRL responses and saves them into this file "
                        "as an update; the signatures stay valid.")
        self.ltv_button = Gtk.Button(label="Add Long-Term Validation Data",
                                     halign=Gtk.Align.CENTER, margin_top=6)
        self.ltv_button.add_css_class("pill")
        self.ltv_button.add_css_class("suggested-action")
        self.ltv_button.connect("clicked", self._on_add_ltv)
        g.add(self.ltv_button)
        return g

    def _on_add_ltv(self, button):
        button.set_sensitive(False)
        button.set_child(Adw.ButtonContent(label="Adding validation data…",
                                           icon_name="content-loading-symbolic"))
        path, data, password = self.path, self.data, self.password

        def work():
            from . import verify
            try:
                notes, err = verify.add_ltv(path, path, data=data, password=password), None
            except Exception as e:
                notes, err = [], e
            GLib.idle_add(self._ltv_done, notes, err)

        threading.Thread(target=work, daemon=True).start()

    def _ltv_done(self, notes, err):
        if err is not None:
            self.ltv_button.set_label("Add Long-Term Validation Data")
            self.ltv_button.set_sensitive(True)
            show_error(self, "Could not add validation data", str(err))
            return False
        self.close()
        self.on_ltv_added(self.path, notes)
        return False

    def _group(self, n: int, s) -> Adw.PreferencesGroup:
        kind = "Document timestamp" if s.kind == "timestamp" else "Signature"
        g = Adw.PreferencesGroup(
            title=GLib.markup_escape_text(f"{n}. {s.signer or kind}"),
            description=GLib.markup_escape_text(s.headline))

        suffix = Gtk.Box(spacing=6, valign=Gtk.Align.CENTER)
        icon_name, css = _VERDICT_ICON.get(s.verdict, _VERDICT_ICON["warning"])
        icon = Gtk.Image(icon_name=icon_name, pixel_size=20, tooltip_text=s.headline)
        icon.add_css_class(css)
        suffix.append(icon)
        if s.page is not None and s.rect:
            x0, y0, x1, y1 = s.rect
            visible = (x1 - x0) > 1 and (y1 - y0) > 1
            btn = Gtk.Button(label="Show on page" if visible else f"Page {s.page + 1}",
                             tooltip_text=f"Page {s.page + 1}")
            btn.add_css_class("flat")
            btn.connect("clicked", lambda *_: (self.close(), self.on_show(s.page, s.rect)))
            suffix.append(btn)
        g.set_header_suffix(suffix)

        when = _fmt_time(s.signing_time)
        if s.time_source:
            when += f"  ({s.time_source})"
        g.add(_prop_row("Signed" if s.kind == "signature" else "Timestamp", when))
        for title, value in (("Reason", s.reason), ("Location", s.location),
                             ("Contact", s.contact)):
            if value:
                g.add(_prop_row(title, value))
        if s.format:
            g.add(_prop_row("Format", s.format, 2))
        if s.algorithm:
            g.add(_prop_row("Signature algorithm", s.algorithm, 2))
        if s.integrity:
            g.add(_prop_row("Integrity", s.integrity, 3))
        if s.changes:
            g.add(_prop_row("Changes after signing", s.changes, 3))
        if s.locks:
            g.add(_prop_row("Allowed changes", s.locks, 2))
        if s.trust:
            g.add(_prop_row("Signer identity", s.trust, 4))
        if s.qualification:
            g.add(_prop_row("Qualification (eIDAS)", s.qualification, 4))
        if s.revocation:
            g.add(_prop_row("Revocation", s.revocation, 4))
        if s.ltv and s.verdict != "error":
            g.add(_prop_row("Long-term validation", s.ltv, 3))
        if s.timestamp and s.kind == "signature":
            g.add(_prop_row("Timestamp", s.timestamp, 4))
        if s.timestamp_algorithm:
            g.add(_prop_row("Timestamp algorithm", s.timestamp_algorithm, 2))
        if s.error:
            g.add(_prop_row("Problem", s.error, 3))

        if s.cert:
            c = s.cert
            exp = Adw.ExpanderRow(title="Certificate",
                                  subtitle=GLib.markup_escape_text(
                                      f"Valid {c.not_before:%Y-%m-%d} – {c.not_after:%Y-%m-%d}"))
            rows = [
                ("Subject", c.subject),
                ("Issuer", c.issuer),
                ("Serial number", c.serial),
                ("Valid from", _fmt_time(c.not_before)),
                ("Valid until", _fmt_time(c.not_after)),
                ("Public key", c.key),
                ("Key usage", ", ".join(c.key_usage) or "Not restricted"),
                ("SHA-256 fingerprint", c.sha256),
            ]
            if s.chain:
                rows.append(("Other embedded certificates", "\n".join(s.chain)))
            for title, value in rows:
                exp.add_row(_prop_row(title, value, 6))
            g.add(exp)
        return g
