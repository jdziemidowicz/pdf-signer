"""PDF page view with a signature box the user can draw, move and resize."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Graphene", "1.0")
gi.require_version("Gsk", "4.0")
gi.require_version("Pango", "1.0")

import pymupdf
from gi.repository import Gdk, GLib, GObject, Graphene, Gsk, Gtk, Pango

from .signing import Placement

HANDLE = 12  # px, resize handle size
MIN_W, MIN_H = 30.0, 15.0  # points


def _rgba(spec: str) -> Gdk.RGBA:
    c = Gdk.RGBA()
    c.parse(spec)
    return c


# Note: never chain `Struct().init(...)`. In PyGObject the returned wrapper
# does not own the memory, so the temporary is freed while GTK still reads
# it, giving random node bounds that break redrawing.
def _rect(x, y, w, h) -> Graphene.Rect:
    r = Graphene.Rect()
    r.init(x, y, w, h)
    return r


def _rounded(rect: Graphene.Rect) -> Gsk.RoundedRect:
    rr = Gsk.RoundedRect()
    rr.init_from_rect(rect, 0)
    return rr


def _point(x, y) -> Graphene.Point:
    p = Graphene.Point()
    p.init(x, y)
    return p


class PageView(Gtk.Widget):
    """Shows one page; coordinates of the selection are kept in page points
    (displayed orientation, origin top-left), independent of zoom."""

    __gtype_name__ = "PdfSignerPageView"
    __gsignals__ = {"selection-changed": (GObject.SignalFlags.RUN_FIRST, None, ())}

    def __init__(self):
        super().__init__()
        self.doc: pymupdf.Document | None = None
        self.page_index = 0
        self.zoom = 1.0
        self.texture: Gdk.Texture | None = None
        self._tex_key = None
        self.selection: list[float] | None = None  # [x, y, w, h] in points
        self.selection_page = -1
        self.default_size = (180.0, 60.0)
        self.stamp_texture: Gdk.Texture | None = None
        self.show_image = True
        self.show_text = True
        self.preview_lines = ["Digitally signed by", "Your Name", "Date: …"]
        self._highlight = None  # (page, (x0, y0, x1, y1)) in displayed points
        self._highlight_timer = 0

        self._drag_mode = None
        self._drag_origin = None
        self._drag_rect0 = None

        drag = Gtk.GestureDrag()
        drag.connect("drag-begin", self._on_drag_begin)
        drag.connect("drag-update", self._on_drag_update)
        drag.connect("drag-end", self._on_drag_end)
        self.add_controller(drag)
        motion = Gtk.EventControllerMotion()
        motion.connect("motion", self._on_motion)
        self.add_controller(motion)
        self.set_cursor_from_name("crosshair")
        self.set_focusable(True)
        self.set_halign(Gtk.Align.CENTER)
        self.set_valign(Gtk.Align.START)
        self.set_margin_top(16)
        self.set_margin_bottom(16)
        self.add_css_class("pdf-page")

    # ----- document / page -------------------------------------------------

    def set_document(self, doc: pymupdf.Document | None):
        self.doc = doc
        self.page_index = 0
        self.selection = None
        self.selection_page = -1
        self.texture = None
        self._tex_key = None
        self.queue_resize()
        self.emit("selection-changed")

    @property
    def page(self) -> pymupdf.Page | None:
        return self.doc[self.page_index] if self.doc else None

    def page_size(self) -> tuple[float, float]:
        p = self.page
        if p is None:
            return 0.0, 0.0
        r = p.rect  # displayed (rotated) size in points
        return r.width, r.height

    def set_page(self, index: int):
        if not self.doc:
            return
        index = max(0, min(index, self.doc.page_count - 1))
        if index != self.page_index:
            self.page_index = index
            self.queue_resize()
            self.queue_draw()

    def set_zoom(self, zoom: float):
        zoom = max(0.2, min(zoom, 6.0))
        if abs(zoom - self.zoom) > 1e-3:
            self.zoom = zoom
            self.queue_resize()

    def set_stamp_preview(self, image_path: str | None, show_image: bool, show_text: bool,
                          lines: list[str] | None = None):
        self.show_image, self.show_text = show_image, show_text
        if lines:
            self.preview_lines = lines
        self.stamp_texture = None
        if image_path and show_image:
            try:
                self.stamp_texture = Gdk.Texture.new_from_filename(image_path)
            except GLib.Error:
                self.stamp_texture = None
        self.queue_draw()

    def _ensure_texture(self):
        p = self.page
        if p is None:
            self.texture = None
            return
        scale = self.zoom * self.get_scale_factor()
        key = (id(self.doc), self.page_index, round(scale, 3))
        if key == self._tex_key and self.texture is not None:
            return
        pix = p.get_pixmap(matrix=pymupdf.Matrix(scale, scale), alpha=False, annots=True)
        self.texture = Gdk.MemoryTexture.new(
            pix.width, pix.height, Gdk.MemoryFormat.R8G8B8,
            GLib.Bytes.new(pix.samples), pix.stride)
        self._tex_key = key

    # ----- selection --------------------------------------------------------

    def has_selection(self) -> bool:
        return self.selection is not None

    def flash(self, page: int, rect: tuple, seconds: float = 2.5):
        """Briefly outline a rectangle (displayed page points) on a page."""
        self._highlight = (page, rect)
        if self._highlight_timer:
            GLib.source_remove(self._highlight_timer)

        def clear():
            self._highlight = None
            self._highlight_timer = 0
            self.queue_draw()
            return False

        self._highlight_timer = GLib.timeout_add(int(seconds * 1000), clear)
        self.queue_draw()

    def clear_selection(self):
        if self.selection is not None:
            self.selection = None
            self.selection_page = -1
            self.queue_draw()
            self.emit("selection-changed")

    def placement(self) -> Placement | None:
        """Selection converted to PDF user space of its page."""
        if self.selection is None or not self.doc:
            return None
        page = self.doc[self.selection_page]
        x, y, w, h = self.selection
        r = pymupdf.Rect(x, y, x + w, y + h)
        # displayed coords -> unrotated MuPDF coords -> PDF user space (y up)
        r = r * page.derotation_matrix
        r = r * ~page.transformation_matrix
        r.normalize()
        return Placement(page=self.selection_page, x1=r.x0, y1=r.y0, x2=r.x1, y2=r.y1,
                         rotation=page.rotation)

    def _visible_selection(self):
        if self.selection is not None and self.selection_page == self.page_index:
            return self.selection
        return None

    def _clamp(self, x, y, w, h):
        pw, ph = self.page_size()
        w, h = min(max(w, MIN_W), pw), min(max(h, MIN_H), ph)
        x = min(max(x, 0.0), pw - w)
        y = min(max(y, 0.0), ph - h)
        return [x, y, w, h]

    def _hit(self, px, py):
        sel = self._visible_selection()
        if sel is None:
            return None
        z = self.zoom
        x, y, w, h = (v * z for v in sel)
        if x + w - HANDLE <= px <= x + w + 4 and y + h - HANDLE <= py <= y + h + 4:
            return "resize"
        if x <= px <= x + w and y <= py <= y + h:
            return "move"
        return None

    def _on_motion(self, _ctl, px, py):
        hit = self._hit(px, py)
        self.set_cursor_from_name({"resize": "se-resize", "move": "move"}.get(hit, "crosshair"))

    def _on_drag_begin(self, gesture, px, py):
        if not self.doc:
            return
        self.grab_focus()
        hit = self._hit(px, py)
        self._drag_mode = hit or "new"
        self._drag_origin = (px / self.zoom, py / self.zoom)
        self._drag_rect0 = list(self.selection) if hit else None

    def _on_drag_update(self, gesture, dx, dy):
        if not self._drag_mode:
            return
        z = self.zoom
        ox, oy = self._drag_origin
        if self._drag_mode == "move":
            x, y, w, h = self._drag_rect0
            self.selection = self._clamp(x + dx / z, y + dy / z, w, h)
        elif self._drag_mode == "resize":
            x, y, w, h = self._drag_rect0
            self.selection = self._clamp(x, y, w + dx / z, h + dy / z)
        else:
            if abs(dx) < 4 and abs(dy) < 4:
                return
            self.selection = self._drawn_rect(dx, dy)
            self.selection_page = self.page_index
        self.queue_draw()

    def _drawn_rect(self, dx, dy):
        """The box spanned by a new drag from its origin by (dx, dy) pixels."""
        z = self.zoom
        ox, oy = self._drag_origin
        pw, ph = self.page_size()
        x1 = min(max(ox + dx / z, 0), pw)
        y1 = min(max(oy + dy / z, 0), ph)
        return [min(ox, x1), min(oy, y1), abs(x1 - ox), abs(y1 - oy)]

    def _on_drag_end(self, gesture, dx, dy):
        mode, self._drag_mode = self._drag_mode, None
        if not mode:
            return
        z = self.zoom
        if mode == "new":
            if abs(dx) < 4 and abs(dy) < 4:
                # plain click: place a default-size box centred on the click
                ox, oy = self._drag_origin
                w, h = self.default_size
                self.selection = self._clamp(ox - w / 2, oy - h / 2, w, h)
            else:
                # Build the box from the drag itself: the last update may have
                # been under the threshold, leaving no box (or another page's).
                self.selection = self._clamp(*self._drawn_rect(dx, dy))
            self.selection_page = self.page_index
        self.queue_draw()
        self.emit("selection-changed")

    # ----- GTK widget vfuncs -----------------------------------------------

    def do_measure(self, orientation, for_size):
        pw, ph = self.page_size()
        size = int(round((pw if orientation == Gtk.Orientation.HORIZONTAL else ph) * self.zoom))
        return size, size, -1, -1

    def do_snapshot(self, snapshot):
        if not self.doc:
            return
        self._ensure_texture()
        pw, ph = self.page_size()
        W, H = pw * self.zoom, ph * self.zoom
        if W < 1 or H < 1 or self.get_width() < 1:
            return
        page_rect = _rect(0, 0, W, H)
        # drop shadow
        shadow = _rounded(page_rect)
        snapshot.append_outset_shadow(shadow, _rgba("rgba(0,0,0,0.25)"), 0, 2, 1, 8)
        if self.texture:
            snapshot.append_texture(self.texture, page_rect)

        if self._highlight and self._highlight[0] == self.page_index:
            x0, y0, x1, y1 = (v * self.zoom for v in self._highlight[1])
            hr = _rect(x0 - 3, y0 - 3, x1 - x0 + 6, y1 - y0 + 6)
            orange = _rgba("#ff7800")
            snapshot.append_color(_rgba("rgba(255,120,0,0.15)"), hr)
            snapshot.append_border(_rounded(hr), [3] * 4, [orange] * 4)

        sel = self._visible_selection()
        if sel is None:
            return
        z = self.zoom
        x, y, w, h = (v * z for v in sel)
        r = _rect(x, y, w, h)
        snapshot.append_color(_rgba("rgba(53,132,228,0.12)"), r)

        pad = 2 * z
        text_x = x + pad
        if self.show_image and self.stamp_texture:
            tw, th = self.stamp_texture.get_width(), self.stamp_texture.get_height()
            avail_w = (w * 0.45) if self.show_text else (w - 2 * pad)
            avail_h = h - 2 * pad
            s = min(avail_w / tw, avail_h / th)
            iw, ih = tw * s, th * s
            ix = x + pad if self.show_text else x + (w - iw) / 2
            snapshot.append_texture(self.stamp_texture, _rect(ix, y + (h - ih) / 2, iw, ih))
            text_x = ix + iw + 4 * z

        if self.show_text:
            layout = self.create_pango_layout("\n".join(self.preview_lines))
            n = len(self.preview_lines)
            size = max(4.0, min(14.0, (h / z - 4) / (n * 1.25))) * z
            fd = Pango.FontDescription.from_string("Sans")
            fd.set_absolute_size(size * Pango.SCALE)
            layout.set_font_description(fd)
            # shrink to fit the width, as the real stamp does
            avail_w = max(1.0, x + w - text_x - pad)
            lw, lh = layout.get_pixel_size()
            if lw > avail_w:
                fd.set_absolute_size(size * avail_w / lw * Pango.SCALE)
                layout.set_font_description(fd)
                lw, lh = layout.get_pixel_size()
            snapshot.save()
            snapshot.push_clip(r)
            snapshot.translate(_point(text_x, y + max(0, (h - lh) / 2)))
            snapshot.append_layout(layout, _rgba("#1c1c1c"))
            snapshot.pop()
            snapshot.restore()

        # border + resize handle
        blue = _rgba("#3584e4")
        border = _rounded(r)
        snapshot.append_border(border, [1.5] * 4, [blue] * 4)
        snapshot.append_color(blue, _rect(x + w - HANDLE / 1.5, y + h - HANDLE / 1.5,
                                          HANDLE / 1.5, HANDLE / 1.5))
