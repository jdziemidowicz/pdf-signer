"""PDF page view with a signature box the user can draw, move and resize."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Graphene", "1.0")
gi.require_version("Gsk", "4.0")
gi.require_version("Pango", "1.0")

import bisect

import pymupdf
from gi.repository import Gdk, GLib, GObject, Graphene, Gsk, Gtk, Pango

from .signing import IMAGE_BEHIND_TEXT_OPACITY, Placement

HANDLE = 12  # px, resize handle size
PAD = 16  # px around the pages
GAP = 16  # px between pages
TEXTURE_CACHE = 12  # rendered pages kept
# the stamp font (signing.font_path) and its fallbacks
PREVIEW_FONT = "DejaVu Sans, Noto Sans, Liberation Sans, Sans"
MIN_W, MIN_H = 30.0, 15.0  # points
DEFAULT_BOX = (160.0, 40.0)  # points; later clicks reuse the last box size until it is removed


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
    """Shows all pages of a document in one column. Coordinates of the
    selection are kept in page points (displayed orientation, origin top-left
    of its page), independent of zoom. Only pages in the visible part of the
    scrolled window are rendered."""

    __gtype_name__ = "PdfSignerPageView"
    __gsignals__ = {
        "selection-changed": (GObject.SignalFlags.RUN_FIRST, None, ()),
        "page-changed": (GObject.SignalFlags.RUN_FIRST, None, ()),
    }

    def __init__(self):
        super().__init__()
        self.doc: pymupdf.Document | None = None
        self.page_index = 0  # the page in view (see current_page)
        self.zoom = 1.0
        self._sizes: list[tuple[float, float]] = []  # displayed page sizes in points
        self._tops: list[float] = []  # page tops in px at the current zoom
        self._height = 0.0  # of all pages with gaps, in px
        self._textures: dict[int, tuple[float, Gdk.Texture]] = {}  # page -> (scale, tex)
        self.vadj: Gtk.Adjustment | None = None
        self._pending_scroll = None  # (page, y in points, px above it), set after layout
        self._layout_dirty = False
        self.selection: list[float] | None = None  # [x, y, w, h] in points
        self.selection_page = -1
        self.default_size = DEFAULT_BOX  # a click places a box this size
        self.locked = False  # the document can't be signed: no new boxes
        self.stamp_texture: Gdk.Texture | None = None
        self.show_image = True
        self.show_text = True
        self.preview_lines = ["Digitally signed by", "Your Name", "…"]
        self._highlight = None  # (page, (x0, y0, x1, y1)) in displayed points
        self._highlight_timer = 0

        self._drag_mode = None
        self._drag_page = -1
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
        self.add_css_class("pdf-page")

    # ----- document / layout -----------------------------------------------

    def set_vadjustment(self, adj: Gtk.Adjustment):
        """The scrolled window's vertical adjustment: tells which pages are
        visible, and is used to scroll to a page."""
        self.vadj = adj
        adj.connect("value-changed", self._on_scrolled)
        adj.connect("notify::page-size", self._on_scrolled)

    def set_document(self, doc: pymupdf.Document | None):
        self.doc = doc
        self.page_index = 0
        self.selection = None
        self.selection_page = -1
        self._sizes = [(p.rect.width, p.rect.height) for p in doc] if doc else []
        self._textures.clear()
        self._relayout()
        self.emit("selection-changed")

    @property
    def page_count(self) -> int:
        return len(self._sizes)

    def page_size(self, index: int | None = None) -> tuple[float, float]:
        """Displayed (rotated) size of a page in points."""
        if not self._sizes:
            return 0.0, 0.0
        return self._sizes[self.page_index if index is None else index]

    def max_page_width(self) -> float:
        return max((w for w, _ in self._sizes), default=0.0)

    def _relayout(self):
        z, y, self._tops = self.zoom, float(PAD), []
        for _, h in self._sizes:
            self._tops.append(y)
            y += h * z + GAP
        self._height = y - GAP + PAD if self._sizes else 0
        self._layout_dirty = True
        self.queue_resize()

    def _page_rect(self, i: int) -> tuple[float, float, float, float]:
        """Page i in widget pixels: x, y, width, height."""
        w, h = self._sizes[i]
        z = self.zoom
        return (self.get_width() - w * z) / 2, self._tops[i], w * z, h * z

    def _page_at(self, py: float) -> int:
        """The page at (or, between pages, just above) widget y."""
        return max(0, bisect.bisect_right(self._tops, py) - 1)

    def _to_page(self, i, px, py) -> tuple[float, float]:
        x, y, _, _ = self._page_rect(i)
        return (px - x) / self.zoom, (py - y) / self.zoom

    def set_zoom(self, zoom: float):
        zoom = max(0.2, min(zoom, 6.0))
        if abs(zoom - self.zoom) > 1e-3:
            # keep the same spot at the top (or a scroll still waiting for layout)
            anchor = None if self._pending_scroll else self.view_anchor()
            self.zoom = zoom
            self._relayout()
            if anchor:
                self.scroll_to(*anchor)

    # ----- scrolling ---------------------------------------------------------

    def current_page(self) -> int:
        """The page covering the upper third of the visible area."""
        if not self._sizes or self.vadj is None:
            return 0
        adj = self.vadj
        if adj.get_value() + adj.get_page_size() >= adj.get_upper() - 1 and adj.get_value() > 0:
            return self.page_count - 1  # scrolled to the end
        return self._page_at(adj.get_value() + adj.get_page_size() / 3)

    def view_anchor(self):
        """(page, y in points, 0) of the top edge of the visible area."""
        if not self._sizes or self.vadj is None:
            return None
        top = self.vadj.get_value()
        i = self._page_at(top)
        return i, (top - self._tops[i]) / self.zoom, 0.0

    def scroll_to(self, page: int, y: float = 0.0, above: float | None = None):
        """Scroll so point y (points) of a page is at the top, with `above`
        pixels showing over it (default: the gap above the page). Waits for
        the layout if it is changing."""
        if not self._sizes or self.vadj is None:
            return
        page = max(0, min(page, self.page_count - 1))
        if above is None:
            above = PAD if page == 0 else GAP / 2
        self._pending_scroll = (page, y, above)
        if not self._layout_dirty:
            self._apply_scroll()

    def _apply_scroll(self):
        if self._pending_scroll is None or not self._sizes:
            return False
        page, y, above = self._pending_scroll
        self._pending_scroll = None
        self.vadj.set_value(max(0.0, self._tops[page] + y * self.zoom - above))
        return False

    def _on_scrolled(self, *_):
        # Pages coming into view still need rendering: the cached render node
        # of this widget only holds the pages that were visible before.
        self.queue_draw()
        i = self.current_page()
        if i != self.page_index:
            self.page_index = i
            self.emit("page-changed")

    def _texture(self, i: int) -> Gdk.Texture:
        scale = round(self.zoom * self.get_scale_factor(), 3)
        cached = self._textures.get(i)
        if cached and cached[0] == scale:
            return cached[1]
        pix = self.doc[i].get_pixmap(matrix=pymupdf.Matrix(scale, scale), alpha=False,
                                     annots=True)
        tex = Gdk.MemoryTexture.new(pix.width, pix.height, Gdk.MemoryFormat.R8G8B8,
                                    GLib.Bytes.new(pix.samples), pix.stride)
        self._textures.pop(i, None)
        self._textures[i] = (scale, tex)
        while len(self._textures) > TEXTURE_CACHE:
            self._textures.pop(next(iter(self._textures)))  # least recently rendered
        return tex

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

    def _clamp(self, page, x, y, w, h):
        pw, ph = self.page_size(page)
        w, h = min(max(w, MIN_W), pw), min(max(h, MIN_H), ph)
        x = min(max(x, 0.0), pw - w)
        y = min(max(y, 0.0), ph - h)
        return [x, y, w, h]

    def _hit(self, px, py):
        if self.selection is None:
            return None
        z = self.zoom
        ox, oy, _, _ = self._page_rect(self.selection_page)
        x, y, w, h = (v * z for v in self.selection)
        x, y = x + ox, y + oy
        if x + w - HANDLE <= px <= x + w + 4 and y + h - HANDLE <= py <= y + h + 4:
            return "resize"
        if x <= px <= x + w and y <= py <= y + h:
            return "move"
        return None

    def _on_motion(self, _ctl, px, py):
        if self.locked:
            self.set_cursor_from_name("default")
            return
        hit = self._hit(px, py)
        self.set_cursor_from_name({"resize": "se-resize", "move": "move"}.get(hit, "crosshair"))

    def _on_drag_begin(self, gesture, px, py):
        if not self.doc or self.locked:
            return
        self.grab_focus()
        hit = self._hit(px, py)
        if hit:
            self._drag_page = self.selection_page
        else:
            i = self._page_at(py)
            x, y, w, h = self._page_rect(i)
            if not (x <= px <= x + w and y <= py <= y + h):
                return  # in the margin or between pages
            self._drag_page = i
        self._drag_mode = hit or "new"
        self._drag_origin = self._to_page(self._drag_page, px, py)
        self._drag_rect0 = list(self.selection) if hit else None

    def _on_drag_update(self, gesture, dx, dy):
        if not self._drag_mode:
            return
        z, i = self.zoom, self._drag_page
        if self._drag_mode == "move":
            x, y, w, h = self._drag_rect0
            self.selection = self._clamp(i, x + dx / z, y + dy / z, w, h)
        elif self._drag_mode == "resize":
            x, y, w, h = self._drag_rect0
            self.selection = self._clamp(i, x, y, w + dx / z, h + dy / z)
        else:
            if abs(dx) < 4 and abs(dy) < 4:
                return
            self.selection = self._drawn_rect(dx, dy)
            self.selection_page = i
        self.queue_draw()

    def _drawn_rect(self, dx, dy):
        """The box spanned by a new drag from its origin by (dx, dy) pixels,
        kept on the page where the drag started."""
        z = self.zoom
        ox, oy = self._drag_origin
        pw, ph = self.page_size(self._drag_page)
        x1 = min(max(ox + dx / z, 0), pw)
        y1 = min(max(oy + dy / z, 0), ph)
        return [min(ox, x1), min(oy, y1), abs(x1 - ox), abs(y1 - oy)]

    def _on_drag_end(self, gesture, dx, dy):
        mode, self._drag_mode = self._drag_mode, None
        if not mode:
            return
        i = self._drag_page
        if mode == "new":
            if abs(dx) < 4 and abs(dy) < 4:
                # plain click: place a default-size box centred on the click
                ox, oy = self._drag_origin
                w, h = self.default_size
                self.selection = self._clamp(i, ox - w / 2, oy - h / 2, w, h)
            else:
                # Build the box from the drag itself: the last update may have
                # been under the threshold, leaving no box (or another page's).
                self.selection = self._clamp(i, *self._drawn_rect(dx, dy))
            self.selection_page = i
        self.queue_draw()
        self.emit("selection-changed")

    # ----- GTK widget vfuncs -----------------------------------------------

    def do_measure(self, orientation, for_size):
        if orientation == Gtk.Orientation.HORIZONTAL:
            size = int(round(self.max_page_width() * self.zoom)) + 2 * PAD if self._sizes else 0
        else:
            size = int(round(self._height))
        return size, size, -1, -1

    def do_size_allocate(self, width, height, baseline):
        self._layout_dirty = False
        if self._pending_scroll is not None:
            # the scrolled window has the new size by now; scroll after this pass
            GLib.idle_add(self._apply_scroll)

    def do_snapshot(self, snapshot):
        if not self.doc or self.get_width() < 1:
            return
        if self.vadj is not None:
            top = self.vadj.get_value()
            bottom = top + self.vadj.get_page_size()
        else:
            top, bottom = 0, self.get_height()
        first = self._page_at(top)
        last = self._page_at(bottom)
        for i in range(first, last + 1):
            x, y, W, H = self._page_rect(i)
            if W < 1 or H < 1:
                continue
            snapshot.save()
            snapshot.translate(_point(x, y))
            self._draw_page(snapshot, i, W, H)
            snapshot.restore()

    def _draw_page(self, snapshot, i, W, H):
        page_rect = _rect(0, 0, W, H)
        # drop shadow
        shadow = _rounded(page_rect)
        snapshot.append_outset_shadow(shadow, _rgba("rgba(0,0,0,0.25)"), 0, 2, 1, 8)
        snapshot.append_texture(self._texture(i), page_rect)

        if self._highlight and self._highlight[0] == i:
            x0, y0, x1, y1 = (v * self.zoom for v in self._highlight[1])
            hr = _rect(x0 - 3, y0 - 3, x1 - x0 + 6, y1 - y0 + 6)
            orange = _rgba("#ff7800")
            snapshot.append_color(_rgba("rgba(255,120,0,0.15)"), hr)
            snapshot.append_border(_rounded(hr), [3] * 4, [orange] * 4)

        if self.selection is None or self.selection_page != i:
            return
        z = self.zoom
        x, y, w, h = (v * z for v in self.selection)
        r = _rect(x, y, w, h)
        snapshot.append_color(_rgba("rgba(53,132,228,0.12)"), r)

        pad = 2 * z
        if self.show_image and self.stamp_texture:
            tw, th = self.stamp_texture.get_width(), self.stamp_texture.get_height()
            avail_w = w - 2 * pad
            avail_h = h - 2 * pad
            s = min(avail_w / tw, avail_h / th)
            iw, ih = tw * s, th * s
            snapshot.push_opacity(IMAGE_BEHIND_TEXT_OPACITY if self.show_text else 1.0)
            snapshot.append_texture(self.stamp_texture,
                                    _rect(x + (w - iw) / 2, y + (h - ih) / 2, iw, ih))
            snapshot.pop()

        if self.show_text:
            # Same sizing as signing.build_stamp_style: whole points, leading
            # 1.2 x the size, everything shrunk together to fit the width.
            n = len(self.preview_lines)
            size_pt = max(4, min(14, int((h / z - 4) / (n * 1.25))))
            lead_pt = round(size_pt * 1.2) or size_pt
            fd = Pango.FontDescription.from_string(PREVIEW_FONT)

            def layouts(px):
                fd.set_absolute_size(px * Pango.SCALE)
                out = []
                for line in self.preview_lines:
                    lay = self.create_pango_layout(line)
                    lay.set_font_description(fd)
                    out.append(lay)
                return out

            lines = layouts(size_pt * z)
            avail_w = max(1.0, w - 2 * pad)
            widest = max(lay.get_pixel_size()[0] for lay in lines)
            k = min(1.0, avail_w / widest) if widest else 1.0
            if k < 1.0:
                lines = layouts(size_pt * z * k)
            lead = lead_pt * z * k
            top = y + max(0.0, (h - n * lead) / 2)
            snapshot.save()
            snapshot.push_clip(r)
            for i, lay in enumerate(lines):
                snapshot.save()
                snapshot.translate(_point(x + pad, top + i * lead))
                snapshot.append_layout(lay, _rgba("#1c1c1c"))
                snapshot.restore()
            snapshot.pop()
            snapshot.restore()

        # border + resize handle
        blue = _rgba("#3584e4")
        border = _rounded(r)
        snapshot.append_border(border, [1.5] * 4, [blue] * 4)
        snapshot.append_color(blue, _rect(x + w - HANDLE / 1.5, y + h - HANDLE / 1.5,
                                          HANDLE / 1.5, HANDLE / 1.5))
