"""PDF signing with pyHanko: visible PAdES signature, key on a PKCS#11 token."""

from __future__ import annotations

import dataclasses
import logging
import io
import os
from dataclasses import dataclass
from pathlib import Path

from asn1crypto import algos
from PIL import Image
from pyhanko.pdf_utils import layout
from pyhanko.pdf_utils.content import AppearanceContent
from pyhanko.pdf_utils.font.opentype import GlyphAccumulatorFactory
from pyhanko.pdf_utils.images import PdfImage
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.text import TextBoxStyle
from pyhanko.sign import fields, signers
from pyhanko.sign.attributes import TSTProvider
from pyhanko.sign.fields import SigSeedSubFilter
from pyhanko.sign.pkcs11 import PKCS11Signer, _hash_fully
from pyhanko.sign.signers.pdf_byterange import BuildProps
from pyhanko.sign.signers.pdf_cms import UnsignedAttributeProviderSpec
from pyhanko_certvalidator.registry import SimpleCertificateStore
from pyhanko.stamp import StaticStampStyle, TextStampStyle

from . import APP_NAME, VERSION, encryption
from . import token as tok
from .config import APPEARANCE_IMAGE, APPEARANCE_IMAGE_TEXT, APPEARANCE_TEXT, check_unchanged, write_atomic

log = logging.getLogger(__name__)

DATA_DIR = Path(__file__).parent / "data"
# Opacity of the stamp image when text is drawn over it (also in the preview)
IMAGE_BEHIND_TEXT_OPACITY = 0.3
STAMP_MARGIN = 2  # points around the stamp's image and text
STAMP_TIME_FORMAT = "%Y-%m-%d %H:%M %Z"
_SYSTEM_FONTS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
]


def font_path() -> str:
    """A Unicode TrueType font usable by pyHanko.

    pyHanko writes glyph widths in raw font units, which is only correct for
    fonts with 1000 units per em. Most system fonts use 2048, so convert a
    copy once and cache it.

    The TrueType hinting is removed: rescaling doesn't fix the values
    hard-coded in the hinting programs, and renderers that run them (Adobe
    Acrobat on Windows) draw the glyphs squashed and twice as tall.
    """
    from fontTools.ttLib import TTFont

    src = next((p for p in _SYSTEM_FONTS if os.path.isfile(p)), None)
    if src is None:
        raise RuntimeError("No TrueType font found for the signature text "
                           "(install fonts-dejavu-core)")
    font = TTFont(src, lazy=True)
    if font["head"].unitsPerEm == 1000:
        return src
    cache_dir = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "pdf-signer"
    dest = cache_dir / (Path(src).stem + "-1000upm-v3.ttf")
    if not dest.is_file() or dest.stat().st_mtime < os.path.getmtime(src):
        from fontTools.ttLib.scaleUpem import scale_upem
        font = TTFont(src)
        scale_upem(font, 1000)
        _remove_hinting(font)
        if "FFTM" in font:
            del font["FFTM"]
        cache_dir.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(".tmp")
        font.save(str(tmp))
        tmp.replace(dest)
        for old in cache_dir.glob(Path(src).stem + "-1000upm*.ttf"):
            if old != dest:
                old.unlink(missing_ok=True)
    return str(dest)


def _remove_hinting(font) -> None:
    """Drop TrueType hinting: glyph programs and the tables that drive them."""
    for tag in ("fpgm", "prep", "cvt ", "hdmx", "VDMX", "LTSH", "cvar"):
        if tag in font:
            del font[tag]
    if "glyf" in font:
        glyf = font["glyf"]
        for name in font.getGlyphOrder():
            glyf[name].removeHinting()
    if "maxp" in font and font["maxp"].tableVersion >= 0x00010000:
        maxp = font["maxp"]
        for attr in ("maxZones", "maxTwilightPoints", "maxStorage",
                     "maxFunctionDefs", "maxInstructionDefs", "maxStackElements",
                     "maxSizeOfInstructions"):
            setattr(maxp, attr, 0)
        maxp.maxZones = 1  # 0 isn't valid
    if "gasp" in font:
        # Without hinting, ask for smoothing at every size
        font["gasp"].version = 1
        font["gasp"].gaspRange = {0xFFFF: 0x000F}


@dataclass
class Placement:
    page: int  # 0-based page index
    # Rectangle in PDF user space of the page (points, origin bottom-left)
    x1: float
    y1: float
    x2: float
    y2: float
    rotation: int = 0  # page /Rotate, so the stamp is drawn upright


@dataclass
class SignRequest:
    input_path: str
    output_path: str
    entry: tok.CertEntry
    pin: str | None
    placement: Placement
    appearance: str = APPEARANCE_IMAGE_TEXT
    image_path: str = ""
    show_date: bool = True
    tsa_url: str = ""
    ltv: bool = True  # embed long-term validation data (needs network)
    archive_timestamp: bool = False  # B-LTA document timestamp (needs ltv and tsa_url)
    pss: bool = False  # RSA-PSS instead of RSA PKCS#1 v1.5
    lock: bool = False  # forbid further changes and signatures after this one
    # The document as shown to the user. These bytes are signed, and signing is
    # refused if input_path holds anything else by then. None: read input_path.
    data: bytes | None = None
    password: str | None = None  # opens the document, if it is encrypted


# RSA-PSS with SHA-256, MGF1 with SHA-256 and a 32-byte salt (the hash length,
# as ETSI TS 119 312 recommends; pyHanko would pick the longest possible salt)
_PSS_SHA256 = algos.SignedDigestAlgorithm({
    "algorithm": "rsassa_pss",
    "parameters": algos.RSASSAPSSParams({
        "hash_algorithm": {"algorithm": "sha256"},
        "mask_gen_algorithm": {"algorithm": "mgf1", "parameters": {"algorithm": "sha256"}},
        "salt_length": 32,
        "trailer_field": "trailer_field_bc",
    }),
})


class _Signer(PKCS11Signer):
    """PKCS11Signer that doesn't put the signing certificate into the CMS
    twice. pyHanko adds it next to the other certificates in a set of ASN.1
    objects, which doesn't drop duplicates."""

    @property
    def cert_registry(self):
        leaf = self.signing_cert.dump()
        return SimpleCertificateStore.from_certs(
            [c for c in super().cert_registry if c.dump() != leaf])


# Hash for the timestamp over the signature. pyHanko uses the signature's
# hash, but timestamp servers often refuse SHAKE256 (Ed448).
def _timestamp_digest(digest_algorithm: str) -> str:
    return "sha512" if digest_algorithm == "shake256" else digest_algorithm


class _SignatureTimestamp(UnsignedAttributeProviderSpec):
    """Timestamps the signature value, as pyHanko's default does, but with
    a hash timestamp servers accept (`_timestamp_digest`)."""

    def __init__(self, timestamper):
        self.timestamper = timestamper

    def unsigned_attr_providers(self, signature, signed_attrs, digest_algorithm):
        yield TSTProvider(digest_algorithm=_timestamp_digest(digest_algorithm),
                          data_to_ts=signature, timestamper=self.timestamper)


class _PssSigner(_Signer):
    """PKCS11Signer that can also do RSA-PSS on tokens with only the raw
    CKM_RSA_PKCS_PSS mechanism (pyHanko refuses raw PSS): the digest is
    computed on the host and the token pads and signs it."""

    def _select_pkcs11_signing_params(self, digest_algorithm, sign_kwargs):
        if not self.use_raw_mechanism:
            return super()._select_pkcs11_signing_params(digest_algorithm, sign_kwargs)
        from pkcs11 import Mechanism
        from pyhanko.sign.pkcs11 import select_pkcs11_signing_params

        digest_algorithm = digest_algorithm.lower()
        spec = select_pkcs11_signing_params(
            self.get_signature_mechanism_for_digest(digest_algorithm),
            digest_algorithm, use_raw_mechanism=False, sign_kwargs=sign_kwargs)
        # same PSS parameters (hash, MGF1, salt length), over a precomputed digest
        return dataclasses.replace(
            spec, sign_kwargs={**spec.sign_kwargs, "mechanism": Mechanism.RSA_PKCS_PSS},
            pre_sign_transform=_hash_fully(digest_algorithm, wrap_digest_info=False))


def _esc(s: str) -> str:
    return s.replace("%", "%%")


def stamp_lines(signer_name: str, when: str | None) -> list[str]:
    """The stamp's text (also in the preview); `when` is None to leave out the date."""
    lines = ["Digitally signed by", signer_name]
    if when is not None:
        lines.append(when)
    return lines


def stamp_font(box_h: float, n_lines: int) -> tuple[int, int]:
    """(font size, leading) in whole points for a box `box_h` points high as
    displayed (also in the preview). The text is then shrunk to fit the width."""
    size = max(4, min(14, int((box_h - 2 * STAMP_MARGIN) / (n_lines * 1.25))))
    return size, round(size * 1.2)


class _RotatedStamp(AppearanceContent):
    """Wraps a stamp so it looks upright on a page with a /Rotate entry."""

    def __init__(self, writer, inner, box, rotation):
        super().__init__(writer=writer, box=box)
        self.inner = inner
        self.rotation = rotation

    def render(self) -> bytes:
        inner_bytes = self.inner.render()
        self.import_resources(self.inner.resources)
        w, h = self.box.width, self.box.height
        iw, ih = self.inner.box.width, self.inner.box.height
        if self.rotation == 90:
            cm = b"0 1 -1 0 %g 0 cm" % w
        elif self.rotation == 180:
            cm = b"-1 0 0 -1 %g %g cm" % (iw, ih)
        elif self.rotation == 270:
            cm = b"0 -1 1 0 0 %g cm" % h
        else:
            cm = b""
        return b"q " + cm + b" " + inner_bytes + b" Q"


def _rotating_style(style, rotation: int):
    """Copy of `style` whose stamps are drawn rotated to match the page."""
    base = type(style)

    class Rotating(base):
        def create_stamp(self, writer, box, text_params):
            if rotation in (90, 270):
                inner_box = layout.BoxConstraints(width=box.height, height=box.width)
            else:
                inner_box = layout.BoxConstraints(width=box.width, height=box.height)
            inner = base.create_stamp(self, writer, inner_box, text_params)
            return _RotatedStamp(writer, inner, box, rotation)

    rotated = object.__new__(Rotating)
    rotated.__dict__.update(style.__dict__)
    return rotated


def effective_appearance(appearance: str, image_path: str) -> str:
    """Without an image configured, the stamp shows only text."""
    return appearance if image_path else APPEARANCE_TEXT


def build_stamp_style(req: SignRequest, box_h: float, signer_name: str):
    """Build the appearance for a box displayed box_h points high."""
    image_path = req.image_path
    mode = effective_appearance(req.appearance, image_path)

    background = {}
    if mode != APPEARANCE_TEXT:
        img = Image.open(image_path)
        if img.mode not in ("RGB", "RGBA", "L", "LA"):
            img = img.convert("RGBA")
        background = dict(
            background=PdfImage(img),
            # behind text, the image is faded so the text stays readable
            background_opacity=1.0 if mode == APPEARANCE_IMAGE else IMAGE_BEHIND_TEXT_OPACITY,
            background_layout=layout.SimpleBoxLayoutRule(
                x_align=layout.AxisAlignment.ALIGN_MID,
                y_align=layout.AxisAlignment.ALIGN_MID,
                margins=layout.Margins.uniform(STAMP_MARGIN),
                inner_content_scaling=layout.InnerScaling.STRETCH_TO_FIT,
            ),
        )

    if mode == APPEARANCE_IMAGE:
        return StaticStampStyle(border_width=0, **background)

    # pyHanko fills in %(ts)s
    lines = stamp_lines(_esc(signer_name), "%(ts)s" if req.show_date else None)
    font_size, leading = stamp_font(box_h, len(lines))
    text_style = TextBoxStyle(
        font=GlyphAccumulatorFactory(font_path()),
        font_size=font_size,
        leading=leading,
        border_width=0,
        # pyHanko's default puts 10 pt around the text, and the result is then
        # shrunk into the box: the text came out much smaller than previewed.
        box_layout_rule=layout.SimpleBoxLayoutRule(
            x_align=layout.AxisAlignment.ALIGN_MIN,
            y_align=layout.AxisAlignment.ALIGN_MID,
            margins=layout.Margins.uniform(0),
        ),
    )

    return TextStampStyle(
        stamp_text="\n".join(lines),
        timestamp_format=STAMP_TIME_FORMAT,
        text_box_style=text_style,
        border_width=0,
        inner_content_layout=layout.SimpleBoxLayoutRule(
            x_align=layout.AxisAlignment.ALIGN_MIN,
            y_align=layout.AxisAlignment.ALIGN_MID,
            margins=layout.Margins.uniform(STAMP_MARGIN),
        ),
        **background,
    )


def _unique_field_name(reader: PdfFileReader) -> str:
    existing = set()
    try:
        for name, _, _ in fields.enumerate_sig_fields(reader, filled_status=None):
            existing.add(name)
    except Exception:
        pass
    n = len(existing) + 1
    while f"Signature{n}" in existing:
        n += 1
    return f"Signature{n}"


def sign(req: SignRequest) -> list[str]:
    """Sign req.input_path into req.output_path. Raises on failure.

    Returns notes for the user (e.g. why LTV data couldn't be embedded)."""
    notes: list[str] = []
    entry = req.entry
    pl = req.placement

    if req.data is not None:
        data = req.data
        check_unchanged(req.input_path, data)  # before a PIN attempt is made
    else:
        with open(req.input_path, "rb") as inf:
            data = inf.read()

    # An encrypted document stays encrypted, with the same passwords
    if not encryption.may_sign(data, req.password):
        raise RuntimeError("The author of this document doesn't allow signing it without "
                           "the permissions password.")
    writer = IncrementalPdfFileWriter.from_reader(encryption.open_reader(data, req.password))
    from . import verify
    locked_by = verify.locking_signer(writer.prev)
    if locked_by:
        raise RuntimeError(f"This document was locked when {locked_by} signed it, so it "
                           "can't be signed again.")

    # Check before logging in, so an expired certificate costs no PIN attempt.
    problem = entry.validity_problem()
    if problem:
        raise RuntimeError(problem)
    session = tok.open_signing_session(entry, req.pin)
    try:
        key_id = tok.find_private_key_id(session, entry)
        timestamper = None
        if req.tsa_url:
            from pyhanko.sign.timestamps.requests_client import HTTPTimeStamper
            timestamper = HTTPTimeStamper(req.tsa_url, timeout=15)

        # With LTV, check first, so a certificate that can't be validated (or a
        # network problem) means "sign without LTV" rather than a failed
        # signature. The check also finds the intermediate CAs, which go into
        # the signature so it carries its whole chain (as Acrobat's do).
        ca_chain = list(entry.chain)
        ltv_context = None
        if req.ltv:
            make_context = verify.ltv_context_factory([entry.cert, *entry.chain],
                                                      timestamper=timestamper)
            problem, intermediates = verify.check_ltv(make_context, entry.cert, entry.chain,
                                                      timestamper)
            known = {c.dump() for c in ca_chain}
            ca_chain += [c for c in intermediates if c.dump() not in known]
            if problem is None:
                ltv_context = make_context
            else:
                log.info("signing without LTV: %s", problem)
                notes.append("Signed without long-term validation data: " + problem + ". "
                             "Viewers such as Acrobat Reader will report that the "
                             "signature is not LTV enabled.")

        if req.pss:
            if entry.cert.public_key.algorithm != "rsa":
                raise RuntimeError("RSA-PSS needs an RSA key, and this certificate has "
                                   "another key type. Turn off “Use RSA-PSS” and sign again.")
            signer_cls, raw = _PssSigner, tok.pss_raw_mechanism(session)
        else:
            signer_cls, raw = _Signer, tok.use_raw_mechanism(session, entry)
        # Some keys (YubiKey PIV slot 9c) want the PIN again for each signature.
        # Without a typed PIN (pin pad) there is nothing to pass on.
        sign_kwargs = ({"pin": req.pin}
                       if req.pin and tok.needs_pin_per_signature(session, key_id) else None)
        signer = signer_cls(
            session,
            signing_cert=entry.cert,
            key_id=key_id,
            ca_chain=ca_chain,
            other_certs_to_pull=(),
            use_raw_mechanism=raw,
            signature_mechanism=_PSS_SHA256 if req.pss else None,
            base_sign_kwargs=sign_kwargs,
        )
        if timestamper is not None:
            signer.unsigned_attr_prov_spec = _SignatureTimestamp(timestamper)
        signer_name = entry.subject_name

        rotation = pl.rotation % 360
        # height as seen on screen
        box_h = abs(pl.x2 - pl.x1) if rotation in (90, 270) else abs(pl.y2 - pl.y1)
        style = build_stamp_style(req, box_h, signer_name)
        if rotation:
            style = _rotating_style(style, rotation)

        field_name = _unique_field_name(writer.prev)
        meta = signers.PdfSignatureMetadata(
            field_name=field_name,
            md_algorithm=tok.signing_digest(entry.cert),
            subfilter=SigSeedSubFilter.PADES,
            name=signer_name or None,
            app_build_props=BuildProps(name=APP_NAME, revision=VERSION),
            docmdp_permissions=(fields.MDPPerm.NO_CHANGES if req.lock
                                else fields.MDPPerm.FILL_FORMS),
        )
        archive = req.archive_timestamp and timestamper is not None and ltv_context is not None
        if archive and meta.md_algorithm == "shake256":
            # pyHanko makes the document timestamp with the signature's hash,
            # which timestamp servers often refuse.
            archive = False
            notes.append("Signed without an archive timestamp: it isn't "
                         "supported for Ed448 keys.")
        if ltv_context is not None:
            meta = dataclasses.replace(
                meta,
                embed_validation_info=True,
                validation_context=ltv_context(),
                signer_key_usage=verify.signing_key_usage(entry.cert),
                use_pades_lta=archive,
                timestamp_field_name=f"{field_name}ArchiveTimestamp",
            )
        box = (min(pl.x1, pl.x2), min(pl.y1, pl.y2), max(pl.x1, pl.x2), max(pl.y1, pl.y2))
        pdf_signer = signers.PdfSigner(
            meta,
            signer=signer,
            timestamper=timestamper,
            stamp_style=style,
            new_field_spec=fields.SigFieldSpec(
                sig_field_name=field_name, on_page=pl.page, box=box,
                # "Lock document" as in Acrobat: lock all fields and allow no
                # further changes (DocMDP P=1); validation data and document
                # timestamps may still be added.
                field_mdp_spec=(fields.FieldMDPSpec(fields.FieldMDPAction.ALL)
                                if req.lock else None),
                doc_mdp_update_value=fields.MDPPerm.NO_CHANGES if req.lock else None,
            ),
        )
        out = io.BytesIO()
        pdf_signer.sign_pdf(writer, output=out,
                            appearance_text_params={"signer": signer_name})
    finally:
        session.close()

    check_unchanged(req.input_path, data)  # signing can take a while
    # Write atomically so a failure never leaves a half-written file
    write_atomic(req.output_path, out.getvalue())
    return notes
