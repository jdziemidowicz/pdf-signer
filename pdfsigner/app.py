"""Main window and application."""

from __future__ import annotations

import logging
import os
import sys
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
import pymupdf
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango

from . import APP_ID, APP_NAME, VERSION
from . import encryption, pinstore, signing
from . import token as tok
from .config import APPEARANCE_IMAGE, APPEARANCE_TEXT, Config
from .dialogs import PreferencesDialog, SignaturesDialog, SignDialog, TokenScanner, _filter, _filters, ask_password, friendly_error, show_error
from .viewer import DEFAULT_BOX, PageView

log = logging.getLogger(__name__)

CSS = b"""
.pdf-canvas { background-color: alpha(@view_fg_color, 0.06); }
banner.sig-error > revealer > widget {
  background-color: color-mix(in srgb, @error_bg_color 30%, @window_bg_color); }
banner.sig-warning > revealer > widget {
  background-color: color-mix(in srgb, @warning_bg_color 30%, @window_bg_color); }
banner.sig-ok > revealer > widget {
  background-color: color-mix(in srgb, @success_bg_color 25%, @window_bg_color); }
"""


class MainWindow(Adw.ApplicationWindow):
    def __init__(self, app: "SignerApp"):
        super().__init__(application=app, title=APP_NAME, default_width=980, default_height=900)
        self.config: Config = app.config
        self.path: str | None = None
        # The file's content when it was opened. Showing, checking and signing
        # all use these bytes, so the file can't be swapped in between.
        self.data: bytes = b""
        self.password: str | None = None  # opened the document, only kept in memory
        self.restricted = False  # the author doesn't allow signing it
        self.doc: pymupdf.Document | None = None
        self.fit_width = True
        self.busy = False
        self.locked_by: str | None = None  # signer who locked the open document
        self._check_id = 0  # the latest background signature check
        # Certificates are read while the user reads the document
        self.scanner = TokenScanner(self.config)

        # header
        header = Adw.HeaderBar()
        open_btn = Gtk.Button(icon_name="document-open-symbolic", tooltip_text="Open PDF (Ctrl+O)")
        open_btn.set_action_name("win.open")
        header.pack_start(open_btn)
        self.title = Adw.WindowTitle(title=APP_NAME, subtitle="")
        header.set_title_widget(self.title)

        menu = Gio.Menu()
        doc_section = Gio.Menu()
        doc_section.append("Signatures…", "win.signatures")
        menu.append_section(None, doc_section)
        app_section = Gio.Menu()
        app_section.append("Preferences", "app.preferences")
        app_section.append("About PDF Signer", "app.about")
        menu.append_section(None, app_section)
        header.pack_end(Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu,
                                       primary=True, tooltip_text="Main menu"))
        self.sign_btn = Gtk.Button(label="Sign…", sensitive=False,
                                   tooltip_text="Place the signature on the page first")
        self.sign_btn.add_css_class("suggested-action")
        self.sign_btn.set_action_name("win.sign")
        header.pack_end(self.sign_btn)

        # banner for documents that already contain signatures
        self.banner = Adw.Banner(revealed=False, button_label="Show Signatures",
                                 use_markup=False)
        self.banner.set_action_name("win.signatures")
        self.signature_count = 0

        # banner for documents whose author doesn't allow signing
        self.restricted_banner = Adw.Banner(
            revealed=False, use_markup=False, button_label="Enter Password…",
            title="The author doesn't allow signing this document without the "
                  "permissions password.")
        self.restricted_banner.connect("button-clicked",
                                       lambda *_: self.ask_permissions_password())

        # banner for documents with prepared signature fields (information only:
        # signing always adds a new field)
        self.fields_banner = Adw.Banner(revealed=False, use_markup=False,
                                        button_label="Dismiss")
        self.fields_banner.connect("button-clicked", lambda b: b.set_revealed(False))

        # page view
        self.view = PageView()
        self.view.connect("selection-changed", self._on_selection_changed)
        self.view.connect("page-changed", lambda *_: self._update_ui())
        self.scroller = Gtk.ScrolledWindow(hexpand=True, vexpand=True)
        self.scroller.add_css_class("pdf-canvas")
        # The page fills the viewport, so "scroll to the focused widget" would
        # jump to its end whenever focus returns to it (e.g. a dialog closes).
        self.scroller.set_child(Gtk.Viewport(child=self.view, scroll_to_focus=False))
        self.view.set_vadjustment(self.scroller.get_vadjustment())
        self.scroller.get_hadjustment().connect("notify::page-size", self._on_viewport_resize)

        # bottom bar: hint, page navigation, zoom
        self.hint = Gtk.Label(xalign=0, hexpand=True, ellipsize=Pango.EllipsizeMode.END)
        self.hint.add_css_class("dim-label")
        self.prev_btn = Gtk.Button(icon_name="go-previous-symbolic", tooltip_text="Previous page")
        self.prev_btn.set_action_name("win.prev-page")
        self.next_btn = Gtk.Button(icon_name="go-next-symbolic", tooltip_text="Next page")
        self.next_btn.set_action_name("win.next-page")
        self.page_label = Gtk.Label(width_chars=9)
        zoom_out = Gtk.Button(icon_name="zoom-out-symbolic", tooltip_text="Zoom out (Ctrl+−)")
        zoom_out.set_action_name("win.zoom-out")
        zoom_in = Gtk.Button(icon_name="zoom-in-symbolic", tooltip_text="Zoom in (Ctrl++)")
        zoom_in.set_action_name("win.zoom-in")
        fit = Gtk.Button(icon_name="zoom-fit-best-symbolic", tooltip_text="Fit width (Ctrl+0)")
        fit.set_action_name("win.zoom-fit")
        for b in (self.prev_btn, self.next_btn, zoom_out, zoom_in, fit):
            b.add_css_class("flat")
        bottom = Gtk.Box(spacing=4, margin_start=12, margin_end=6, margin_top=4, margin_bottom=4)
        bottom.append(self.hint)
        bottom.append(self.prev_btn)
        bottom.append(self.page_label)
        bottom.append(self.next_btn)
        bottom.append(Gtk.Separator(orientation=Gtk.Orientation.VERTICAL, margin_start=6,
                                    margin_end=6))
        bottom.append(zoom_out)
        bottom.append(zoom_in)
        bottom.append(fit)

        doc_view = Adw.ToolbarView()
        doc_view.add_top_bar(self.banner)
        doc_view.add_top_bar(self.restricted_banner)
        doc_view.add_top_bar(self.fields_banner)
        doc_view.set_content(self.scroller)
        doc_view.add_bottom_bar(bottom)

        # empty state
        empty = Adw.StatusPage(icon_name="document-edit-symbolic", title="Sign a PDF",
                               description="Open a PDF document or drop it here, place "
                                           "your signature on the page, then sign with your "
                                           "USB token.")
        open2 = Gtk.Button(label="Open PDF…", halign=Gtk.Align.CENTER)
        open2.add_css_class("pill")
        open2.add_css_class("suggested-action")
        open2.set_action_name("win.open")
        empty.set_child(open2)

        # progress overlay
        self.progress = Adw.StatusPage(title="Signing…",
                                       description="Waiting for the token. If your reader has "
                                                   "a PIN pad, enter the PIN there.")
        self.progress.set_child(Adw.Spinner(width_request=48, height_request=48))

        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        self.stack.add_named(empty, "empty")
        self.stack.add_named(doc_view, "doc")
        self.stack.add_named(self.progress, "busy")

        self.toasts = Adw.ToastOverlay(child=self.stack)
        tv = Adw.ToolbarView()
        tv.add_top_bar(header)
        tv.set_content(self.toasts)
        self.set_content(tv)

        # drag & drop
        drop = Gtk.DropTarget.new(Gdk.FileList, Gdk.DragAction.COPY)
        drop.connect("drop", self._on_drop)
        self.add_controller(drop)

        # keys
        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", self._on_key)
        self.add_controller(keys)

        self._add_actions()
        self.refresh_preview()
        self._update_ui()

    # ----- actions -----------------------------------------------------------

    def _add_actions(self):
        def act(name, cb):
            a = Gio.SimpleAction.new(name, None)
            a.connect("activate", lambda *_: cb())
            self.add_action(a)
            return a

        act("open", self.choose_file)
        self.sign_action = act("sign", self.start_sign)
        self.prev_action = act("prev-page", lambda: self.go_page(-1))
        self.next_action = act("next-page", lambda: self.go_page(+1))
        act("zoom-in", lambda: self.zoom_by(1.25))
        act("zoom-out", lambda: self.zoom_by(0.8))
        act("zoom-fit", self.zoom_fit)
        self.signatures_action = act("signatures", self.show_signatures)
        app = self.get_application()
        app.set_accels_for_action("win.open", ["<Control>o"])
        app.set_accels_for_action("win.sign", ["<Control>s"])
        app.set_accels_for_action("win.zoom-in", ["<Control>plus", "<Control>equal"])
        app.set_accels_for_action("win.zoom-out", ["<Control>minus"])
        app.set_accels_for_action("win.zoom-fit", ["<Control>0"])
        app.set_accels_for_action("win.signatures", ["<Control>i"])
        app.set_accels_for_action("win.prev-page", ["Page_Up"])
        app.set_accels_for_action("win.next-page", ["Page_Down"])

    def _on_key(self, _ctl, keyval, _code, _state):
        if keyval in (Gdk.KEY_Delete, Gdk.KEY_Escape, Gdk.KEY_BackSpace) and self.view.has_selection():
            self.view.clear_selection()
            self.view.default_size = DEFAULT_BOX  # forget the box size too
            return True
        return False

    def _update_ui(self):
        has_doc = self.doc is not None
        self.signatures_action.set_enabled(has_doc and self.signature_count > 0)
        if not self.busy:
            self.stack.set_visible_child_name("doc" if has_doc else "empty")
        if has_doc:
            n = self.doc.page_count
            i = self.view.page_index
            self.page_label.set_label(f"{i + 1} / {n}")
            self.prev_action.set_enabled(i > 0)
            self.next_action.set_enabled(i < n - 1)
            self.title.set_title(os.path.basename(self.path))
            self.title.set_subtitle(os.path.dirname(self.path))
        else:
            self.prev_action.set_enabled(False)
            self.next_action.set_enabled(False)
            self.title.set_title(APP_NAME)
            self.title.set_subtitle("")
        sel = self.view.has_selection()
        self.sign_action.set_enabled(has_doc and sel and not self.busy and not self.locked_by
                                     and not self.restricted)
        # (a locked document can't be signed with any password)
        self.restricted_banner.set_revealed(has_doc and self.restricted and not self.locked_by)
        if has_doc and self.locked_by:
            self.sign_btn.set_tooltip_text("This document is locked and can't be signed again")
            self.hint.set_label("This document is locked by a signature and can't be "
                                "signed again.")
            return
        if has_doc and self.restricted:
            self.sign_btn.set_tooltip_text("The author doesn't allow signing this document")
            self.hint.set_label("Signing this document needs the permissions password.")
            return
        self.sign_btn.set_tooltip_text("Sign the document (Ctrl+S)" if sel else
                                       "Place the signature on the page first")
        if sel:
            p = self.view.selection_page + 1
            on = "" if p == self.view.page_index + 1 else f" (on page {p})"
            self.hint.set_label(f"Signature placed{on}. Drag to move, corner to resize, "
                                f"Delete to remove.")
        else:
            self.hint.set_label("Click or drag on the page to place your signature.")

    def refresh_preview(self):
        c = self.config
        mode = signing.effective_appearance(c.appearance, c.image_path)
        when = (GLib.DateTime.new_now_local().format(signing.STAMP_TIME_FORMAT)
                if c.show_date else None)
        lines = signing.stamp_lines(self._signer_preview_name(), when)
        self.view.set_stamp_preview(c.image_path, mode != APPEARANCE_TEXT,
                                    mode != APPEARANCE_IMAGE, lines)

    def _signer_preview_name(self):
        return getattr(self, "_last_signer", None) or "Your Name"

    # ----- file handling ------------------------------------------------------

    def choose_file(self):
        dlg = Gtk.FileDialog(title="Open PDF")
        dlg.set_filters(_filters(_filter("PDF documents", ["application/pdf"], ["*.pdf"])))
        if self.path:
            dlg.set_initial_folder(Gio.File.new_for_path(os.path.dirname(self.path)))

        def done(d, res):
            try:
                f = d.open_finish(res)
            except GLib.Error:
                return
            if f and f.get_path():
                self.open_file(f.get_path())

        dlg.open(self, None, done)

    def _on_drop(self, _target, value, _x, _y):
        files = value.get_files()
        if files and files[0].get_path():
            self.open_file(files[0].get_path())
            return True
        return False

    def open_file(self, path: str, keep_page: bool = False, password: str | None = None):
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as e:
            show_error(self, "Cannot open file", f"{os.path.basename(path)}: {e}")
            return
        self._open_data(path, data, keep_page, password)

    def _open_data(self, path: str, data: bytes, keep_page: bool = False,
                   password: str | None = None):
        name = os.path.basename(path)
        doc = None
        try:
            try:
                doc = pymupdf.open(stream=data)
            except Exception:
                encryption.check_supported(data)  # MuPDF's message doesn't say why
                raise
            if not doc.is_pdf:
                raise ValueError("Not a PDF document")
            may_sign = True
            if doc.needs_pass or doc.metadata.get("encryption"):
                may_sign = encryption.may_sign(data, password)
                if doc.needs_pass and not doc.authenticate(password or ""):
                    raise encryption.PasswordNeeded()
        except encryption.PasswordNeeded:
            doc.close()
            ask_password(
                self, "Password required" if password is None else "Incorrect password",
                f"Enter the password to open {name}.",
                lambda pw: self._open_data(path, data, keep_page, pw))
            return
        except Exception as e:
            if doc is not None:
                doc.close()
            show_error(self, "Cannot open file", f"{name}: {e}")
            return
        # keep_page: the same document reopened (after signing), stay in place
        anchor = self.view.view_anchor() if keep_page and self.doc else None
        if self.doc:
            self.doc.close()
        self.doc, self.path, self.data, self.password = doc, path, data, password
        self.restricted = not may_sign
        self.view.set_document(doc)
        self.view.scroll_to(*(anchor or (0,)))
        self.fit_width = True
        GLib.idle_add(self.zoom_fit)
        self._show_existing_signatures()
        if not keep_page:  # (keep_page: reopened after signing, tokens unchanged)
            self.scanner.start()
        self._update_ui()

    def ask_permissions_password(self, heading="Permissions password"):
        """Lift the author's restrictions on the open document."""
        path, data = self.path, self.data

        def unlock(password):
            if self.data is not data or not self.restricted:
                return  # another document was opened meanwhile
            try:
                allowed = encryption.may_sign(data, password)
            except encryption.PasswordNeeded:
                allowed = False
            except Exception as e:
                show_error(self, "Cannot unlock the document", str(e))
                return
            if allowed:
                self._open_data(path, data, keep_page=True, password=password)
            else:
                self.ask_permissions_password("Incorrect permissions password")

        ask_password(self, heading,
                     "The author set a separate password for changing this document. "
                     "Enter it to sign.", unlock)

    def show_signatures(self):
        if self.doc and self.signature_count:
            SignaturesDialog(self.path, self.data, self._show_signature_on_page,
                             online=self.config.online_checks,
                             on_ltv_added=self._ltv_added,
                             password=self.password).present(self)

    def _ltv_added(self, path, notes):
        self.open_file(path, keep_page=True, password=self.password)
        if notes:
            show_error(self, "Validation data added for some signatures",
                       "These signatures could not be covered:\n\n" + "\n".join(notes))
        else:
            self.toasts.add_toast(Adw.Toast(title="Long-term validation data added",
                                            timeout=5))

    def _show_signature_on_page(self, page, rect):
        # bring the signature into view, a third down the window, and flash it
        adj = self.scroller.get_vadjustment()
        self.view.scroll_to(page, rect[1], above=adj.get_page_size() / 3)
        self.view.flash(page, rect)

    def _show_existing_signatures(self):
        count, locked_by, empty_fields = 0, None, []
        try:
            from . import verify
            reader = encryption.open_reader(self.data, self.password)
            count = len(reader.embedded_signatures)
            locked_by = verify.locking_signer(reader)
            empty_fields = verify.empty_signature_fields(reader, self.data, self.password)
        except Exception as e:
            log.info("cannot read the signatures: %r", e)
        if empty_fields:
            self.fields_banner.set_title(empty_fields_text(empty_fields))
        self.fields_banner.set_revealed(bool(empty_fields))
        self.signature_count = count
        self.locked_by = locked_by
        self.view.locked = bool(locked_by) or self.restricted
        self._check_id += 1
        self._set_banner(f"Checking {count} signature{'s' if count > 1 else ''}…"
                         if count else "", None)
        if count:
            self._check_signatures(self._check_id)

    def _check_signatures(self, check_id):
        """Validate the signatures in the background (online if enabled), then
        say in the banner whether any is invalid, the document was modified, or
        a signature isn't a qualified electronic signature."""
        online = self.config.online_checks
        path, data, password = self.path, self.data, self.password

        def work():
            from . import verify
            try:
                result = verify.inspect(path, online=online, data=data, password=password)
            except Exception as e:
                log.info("signature check failed: %r", e)
                result = None
            GLib.idle_add(self._signatures_checked, check_id, result)

        threading.Thread(target=work, daemon=True).start()

    def _signatures_checked(self, check_id, result):
        if check_id != self._check_id:
            return False  # another document was opened meanwhile
        if result is None:
            self._set_banner("Couldn't check the signatures; see Signatures.", "sig-warning")
            return False
        text, style = signature_summary(result)
        self._set_banner(text, style)
        return False

    def _set_banner(self, text, style):
        if self.locked_by and text:
            text += " Locked: can't be signed again."
        self.banner.set_title(text)
        for cls in ("sig-error", "sig-warning", "sig-ok"):
            self.banner.remove_css_class(cls)
        if style:
            self.banner.add_css_class(style)
        self.banner.set_revealed(bool(text))

    # ----- navigation / zoom ---------------------------------------------------

    def go_page(self, delta):
        if self.doc:
            self.view.scroll_to(self.view.current_page() + delta)

    def zoom_by(self, f):
        self.fit_width = False
        self.view.set_zoom(self.view.zoom * f)

    def zoom_fit(self):
        if not self.doc:
            return False
        self.fit_width = True
        avail = self.scroller.get_width() - 48
        pw = self.view.max_page_width()
        if avail > 50 and pw > 0:
            self.view.set_zoom(min(avail / pw, 2.0))
        return False

    def _on_viewport_resize(self, *_):
        # deferred: changing the zoom re-queues a resize, not allowed mid-allocation
        if self.fit_width:
            GLib.idle_add(self.zoom_fit)

    def _on_selection_changed(self, *_):
        if self.view.selection:
            _, _, w, h = self.view.selection
            self.view.default_size = (w, h)
        self._update_ui()

    # ----- signing --------------------------------------------------------------

    def start_sign(self):
        if not self.doc or not self.view.has_selection() or self.busy:
            return
        SignDialog(self.config, self._do_sign, self.scanner).present(self)

    def _do_sign(self, entry, pin, remember=False, pin_saved=False, pss=False, lock=False):
        # Sign the open file in place: exactly the bytes shown are signed
        # (refused if the file has changed since), and the result replaces it
        # only once signing has succeeded.
        c = self.config
        req = signing.SignRequest(
            input_path=self.path, output_path=self.path, entry=entry, pin=pin,
            placement=self.view.placement(), appearance=c.appearance,
            image_path=c.image_path, show_date=c.show_date,
            tsa_url=c.tsa_url, ltv=c.ltv, archive_timestamp=c.archive_timestamp,
            pss=pss, lock=lock, data=self.data, password=self.password)
        self.busy = True
        self.stack.set_visible_child_name("busy")
        self._update_ui()

        def work():
            try:
                with tok.token_lock:  # not while a background scan runs
                    notes = signing.sign(req)
                GLib.idle_add(self._sign_done, req, None, notes, remember, pin_saved)
            except Exception as e:
                log.exception("signing failed")
                GLib.idle_add(self._sign_done, req, e, [], remember, pin_saved)

        threading.Thread(target=work, daemon=True).start()

    def _sign_done(self, req, error, notes, remember=False, pin_saved=False):
        self.busy = False
        if error is not None:
            self._update_ui()
            message = friendly_error(error)
            if type(error).__name__ in _PIN_ERRORS:
                # Never keep a PIN the token rejected: reusing it would use up
                # the remaining attempts.
                pinstore.clear(req.entry)
                if pin_saved:
                    message += "\n\nThe PIN saved in your keyring was removed."
            show_error(self, "Signing failed", message)
            return False
        if req.pin and remember:
            pinstore.store(req.entry, req.pin)
        elif not req.entry.protected_auth:
            pinstore.clear(req.entry)
        if req.entry.subject_name:
            self._last_signer = req.entry.subject_name
            self.refresh_preview()
        self.open_file(req.output_path, keep_page=True, password=req.password)
        toast = Adw.Toast(title=f"Signed and saved {os.path.basename(req.output_path)}",
                          button_label="Show in Folder", timeout=8)
        toast.connect("button-clicked", lambda *_: self._show_in_folder(req.output_path))
        self.toasts.add_toast(toast)
        if notes:
            show_error(self, "Signed without long-term validation",
                       "\n\n".join(notes) + "\n\nThe signature is valid, but viewers such as "
                       "Acrobat Reader will report that it is not LTV enabled.")
        return False

    def _show_in_folder(self, path):
        launcher = Gtk.FileLauncher.new(Gio.File.new_for_path(path))
        launcher.open_containing_folder(self, None, None)


def _names(sigs) -> str:
    return ", ".join(dict.fromkeys(s.signer or s.field_name for s in sigs))


def empty_fields_text(empty_fields) -> str:
    """Banner text for verify.empty_signature_fields()."""
    n = len(empty_fields)
    shown = [name + (f" (page {page + 1})" if page is not None else "")
             for name, page in empty_fields[:3]]
    if n > 3:
        shown.append(f"{n - 3} more")
    return (f"This document has {n} empty signature field{'s' if n > 1 else ''}: "
            f"{', '.join(shown)}.")


def signature_summary(result) -> tuple[str, str]:
    """(banner text, style class) for a verify.InspectResult: problems first."""
    from .verify import ERROR, OK

    all_sigs = result.signatures
    sigs = [s for s in all_sigs if s.kind == "signature"]
    n = len(sigs)
    modified = [s for s in all_sigs if s.modified]
    invalid = [s for s in all_sigs if s.verdict == ERROR and not s.modified]
    not_qes = [s for s in sigs if s.qes is False]
    parts, style = [], "sig-ok"
    if modified:
        parts.append(f"Modified after signing by {_names(modified)}.")
        style = "sig-error"
    if invalid:
        parts.append(f"Invalid signature: {_names(invalid)}.")
        style = "sig-error"
    if not_qes:
        parts.append(f"Not qualified (QES): {_names(not_qes)}.")
        if style == "sig-ok":
            style = "sig-warning"
    if parts:
        return " ".join(parts), style
    every = "Both" if n == 2 else f"All {n}"
    valid = "Signature valid" if n == 1 else f"{every} signatures valid"
    if not result.online:
        return f"{valid}. QES not checked (online verification is off).", "sig-warning"
    # Valid, but something is uncertain (e.g. revocation couldn't be checked):
    # never show that as a plain "valid QES".
    unsure = [s for s in all_sigs if s.verdict != OK]
    if unsure:
        return " ".join(f"{h}: {_names([s for s in unsure if s.headline == h])}."
                        for h in dict.fromkeys(s.headline for s in unsure)), "sig-warning"
    if all(s.qes for s in sigs):
        return ("Valid qualified signature (QES)." if n == 1
                else f"{every} signatures are valid QES."), "sig-ok"
    return f"{valid}. QES couldn't be checked for all; see Signatures.", "sig-warning"


# Token errors that mean the PIN is wrong or can't be used any more
_PIN_ERRORS = {"PinIncorrect", "PinInvalid", "PinLenRange", "PinLocked", "PinExpired"}


class SignerApp(Adw.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID,
                         flags=Gio.ApplicationFlags.HANDLES_OPEN | Gio.ApplicationFlags.NON_UNIQUE)
        self.config = Config.load()
        GLib.set_application_name(APP_NAME)
        Gtk.Window.set_default_icon_name(APP_ID)

    def do_startup(self):
        Adw.Application.do_startup(self)
        provider = Gtk.CssProvider()
        provider.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        for name, cb in (("preferences", self.show_preferences), ("about", self.show_about),
                         ("quit", self.quit)):
            a = Gio.SimpleAction.new(name, None)
            a.connect("activate", lambda *_a, cb=cb: cb())
            self.add_action(a)
        self.set_accels_for_action("app.preferences", ["<Control>comma"])
        self.set_accels_for_action("app.quit", ["<Control>q"])

    def _window(self) -> MainWindow:
        win = self.get_active_window()
        if win is None:
            win = MainWindow(self)
        return win

    def do_activate(self):
        self._window().present()

    def do_open(self, files, n_files, hint):
        win = self._window()
        win.present()
        if files and files[0].get_path():
            win.open_file(files[0].get_path())

    def show_preferences(self):
        win = self.get_active_window()

        def changed():
            if isinstance(win, MainWindow):
                win.refresh_preview()
                win.view.queue_draw()

        PreferencesDialog(self.config, changed).present(win)

    def show_about(self):
        about = Adw.AboutDialog(
            application_name=APP_NAME, application_icon=APP_ID,
            version=VERSION,
            comments="Sign PDF documents with a certificate on a USB token or smart card "
                     "(PKCS#11), with a visible signature stamp.",
            license_type=Gtk.License.MIT_X11)
        about.add_credit_section("Built with", ["pyHanko", "PyMuPDF", "GTK", "libadwaita"])
        about.present(self.get_active_window())


def main():
    logging.basicConfig(level=os.environ.get("PDF_SIGNER_LOG", "WARNING").upper())
    logging.getLogger("fontTools").setLevel(logging.ERROR)
    import warnings
    warnings.filterwarnings("ignore", category=FutureWarning)
    return SignerApp().run(sys.argv)
