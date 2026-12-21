"""Inspect and validate signatures already present in a PDF.

Offline mode checks integrity and trust against the system root store.
Online mode additionally uses the EU Trusted List (eIDAS) as a trust source,
assesses whether signatures are qualified, and checks certificate revocation
through OCSP/CRL.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import pymupdf
from asn1crypto import pem, x509
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.diff_analysis import ModificationLevel
from pyhanko.sign.validation import validate_pdf_signature, validate_pdf_timestamp
from pyhanko.sign.validation.settings import KeyUsageConstraints
from pyhanko.sign.validation.status import SignatureCoverageLevel
from pyhanko_certvalidator import ValidationContext

log = logging.getLogger(__name__)

# pyHanko logs every untrusted certificate (normal for qualified EU certs,
# whose roots aren't in the system store) as an error with a traceback.
# The outcome is reported in the UI, so keep the console quiet.
for _name_ in ("pyhanko.sign.validation", "pyhanko_certvalidator", "pyhanko.sign.diff_analysis",
               "pyhanko.sign.validation.qualified"):
    logging.getLogger(_name_).setLevel(logging.CRITICAL)


def _patch_non_root_anchor_revocation():
    """Work around a pyhanko-certvalidator bug with non-self-signed anchors.

    EU trusted lists make *issuing* CAs trust anchors; those certificates
    are not self-signed. When checking a CRL (or the CRL of a delegated OCSP
    responder) signed by such an anchor, certvalidator calls
    ValidationPath.truncate_to_issuer_and_append(<anchor cert>), which looks
    for the anchor's own issuer in the path, fails with LookupError, and the
    revocation check is rejected ("chain of trust for the CRL issuer could
    not be determined"). If the certificate *is* the anchor, the path to it
    is just the anchor.
    """
    try:
        from pyhanko_certvalidator.authority import AuthorityWithCert
        from pyhanko_certvalidator.path import ValidationPath
    except ImportError:
        return
    original = ValidationPath.truncate_to_issuer_and_append
    if getattr(original, "_pdfsigner_patched", False):
        return

    def truncate_to_issuer_and_append(self, cert):
        root = self.trust_anchor.authority
        if isinstance(root, AuthorityWithCert) and root.certificate.dump() == cert.dump():
            return ValidationPath(self.trust_anchor, interm=[], leaf=None)
        return original(self, cert)

    truncate_to_issuer_and_append._pdfsigner_patched = True
    ValidationPath.truncate_to_issuer_and_append = truncate_to_issuer_and_append


_patch_non_root_anchor_revocation()

SYSTEM_CA_BUNDLES = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
]
EUTL_CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "pdf-signer" / "eutl"
EUTL_MAX_AGE = timedelta(hours=24)

# EU/EEA territories that publish trusted lists (ISO 3166-1; Greece uses EL)
EU_TERRITORIES = {
    "AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "EL", "ES", "FI", "FR", "HR",
    "HU", "IE", "IS", "IT", "LI", "LT", "LU", "LV", "MT", "NL", "NO", "PL", "PT",
    "RO", "SE", "SI", "SK",
}

# Overall verdicts
OK, WARNING, ERROR = "ok", "warning", "error"
_RANK = [OK, WARNING, ERROR]


@dataclass
class CertDetails:
    subject: str
    issuer: str
    serial: str
    not_before: datetime
    not_after: datetime
    key: str
    key_usage: list[str]
    sha256: str


@dataclass
class SignatureInfo:
    field_name: str
    kind: str  # "signature" or "timestamp"
    signer: str = ""
    signing_time: datetime | None = None
    time_source: str = ""  # "trusted timestamp" / "signer's computer clock"
    reason: str = ""
    location: str = ""
    contact: str = ""
    page: int | None = None  # 0-based
    rect: tuple[float, float, float, float] | None = None  # displayed page coords
    verdict: str = WARNING
    headline: str = ""
    integrity: str = ""
    changes: str = ""
    trust: str = ""
    qualification: str = ""
    revocation: str = ""
    timestamp: str = ""
    md_algorithm: str = ""
    cert: CertDetails | None = None
    chain: list[str] = field(default_factory=list)
    error: str = ""


@dataclass
class InspectResult:
    signatures: list[SignatureInfo]
    online: bool
    trusted_list: str = ""  # what was loaded, or why not


def _name(n: x509.Name) -> str:
    try:
        native = n.native
        for key in ("common_name", "organization_name"):
            if native.get(key):
                v = native[key]
                return v if isinstance(v, str) else ", ".join(v)
    except Exception:
        pass
    return n.human_friendly


def _country(n: x509.Name) -> str | None:
    try:
        c = n.native.get("country_name")
    except Exception:
        return None
    if not c:
        return None
    c = c.upper()
    return "EL" if c == "GR" else c


def _cert_details(c: x509.Certificate) -> CertDetails:
    pub = c.public_key
    try:
        key = f"{pub.algorithm.upper()} {pub.bit_size} bits"
    except Exception:
        key = pub.algorithm.upper()
    ku = c.key_usage_value
    return CertDetails(
        subject=c.subject.human_friendly,
        issuer=c.issuer.human_friendly,
        serial=format(c.serial_number, "X"),
        not_before=c.not_valid_before,
        not_after=c.not_valid_after,
        key=key,
        key_usage=[u.replace("_", " ") for u in sorted(ku.native)] if ku else [],
        sha256=":".join(f"{b:02X}" for b in hashlib.sha256(c.dump()).digest()),
    )


_roots_cache: list[x509.Certificate] | None = None


def system_roots() -> list[x509.Certificate]:
    global _roots_cache
    if _roots_cache is not None:
        return _roots_cache
    roots = []
    for bundle in SYSTEM_CA_BUNDLES:
        if not os.path.isfile(bundle):
            continue
        with open(bundle, "rb") as f:
            data = f.read()
        for _, _, der in pem.unarmor(data, multiple=True):
            try:
                roots.append(x509.Certificate.load(der))
            except Exception:
                pass
        break
    _roots_cache = roots
    return roots


# ----- EU Trusted List ---------------------------------------------------------

def load_trusted_list(territories: set[str]):
    """Fetch (or read from cache) and verify the EU LOTL and the national
    trusted lists of `territories`. Returns (registry, error strings)."""
    import aiohttp
    from pyhanko.sign.validation.qualified import eutl_fetch

    EUTL_CACHE.mkdir(parents=True, exist_ok=True)
    cache = eutl_fetch.FileSystemTLCache(EUTL_CACHE, EUTL_MAX_AGE)

    async def run():
        timeout = aiohttp.ClientTimeout(total=60)
        async with aiohttp.ClientSession(timeout=timeout) as client:
            return await eutl_fetch.lotl_to_registry(
                None, client, cache=cache, only_territories=territories)

    registry, errors = asyncio.run(run())
    return registry, [str(e) for e in errors]


def _territories_for(sigs) -> set[str]:
    terr = set()
    for sig in sigs:
        try:
            certs = [sig.signer_cert, *sig.other_embedded_certs]
        except Exception:
            continue
        for c in certs:
            cc = _country(c.issuer)
            if cc in EU_TERRITORIES:
                terr.add(cc)
        try:
            # timestamp token certificates (TSA may be in another country)
            tst = sig.signer_info["unsigned_attrs"]
            for attr in tst or []:
                if attr["type"].native == "signature_time_stamp_token":
                    for token in attr["values"]:
                        for c in token["content"]["certificates"]:
                            cc = _country(c.chosen.issuer)
                            if cc in EU_TERRITORIES:
                                terr.add(cc)
        except Exception:
            pass
    return terr


# ----- helpers ---------------------------------------------------------------------

def _widget_locations(path: str) -> dict[str, tuple[int, tuple]]:
    locs = {}
    try:
        doc = pymupdf.open(path)
        for page in doc:
            for w in page.widgets(types=[pymupdf.PDF_WIDGET_TYPE_SIGNATURE]):
                r = w.rect * page.rotation_matrix  # to displayed coordinates
                r.normalize()
                locs.setdefault(w.field_name, (page.number, (r.x0, r.y0, r.x1, r.y1)))
        doc.close()
    except Exception as e:
        log.info("cannot locate signature widgets: %r", e)
    return locs


def _changes_text(status) -> tuple[str, str]:
    """(verdict, text) describing changes made after this signature."""
    cov = status.coverage
    if cov == SignatureCoverageLevel.ENTIRE_FILE:
        return OK, "The document has not been changed since this signature was applied."
    if cov != SignatureCoverageLevel.ENTIRE_REVISION:
        return ERROR, "The signature does not cover the signed revision of the document."
    level = status.modification_level
    if level is None or level == ModificationLevel.OTHER:
        return ERROR, "The document's content was modified after signing."
    if level == ModificationLevel.ANNOTATIONS:
        return WARNING, ("Comments or annotations were added after signing; "
                         "the signed content itself is unchanged.")
    if status.docmdp_ok is False:
        return ERROR, ("The document was changed after signing in a way the signer "
                       "did not permit.")
    if level == ModificationLevel.LTA_UPDATES:
        return OK, "Only validation data or timestamps were added after signing."
    if level == ModificationLevel.FORM_FILLING:
        return OK, ("Later revisions only add signatures or fill in form fields; the "
                    "signed content is unchanged.")
    return OK, "Only data that doesn't change the content was added after signing."


def _trust_text(status, source: str, online: bool) -> tuple[str, str]:
    if status.trusted:
        return OK, f"The signer's certificate is trusted ({source})."
    if status.revocation_details is not None:
        return ERROR, "The signer's certificate has been revoked."
    indic = getattr(status, "trust_problem_indic", None)
    name = getattr(indic, "name", "") if indic else ""
    if "REVOKED" in name:
        return ERROR, "The signer's certificate has been revoked."
    if "EXPIRED" in name or "OUT_OF_BOUNDS" in name:
        return WARNING, "The signer's certificate was not valid at the validation time."
    if online:
        return WARNING, ("The issuer is neither on the EU Trusted List nor in this "
                         "computer's trusted root store.")
    return WARNING, ("The issuer is not in this computer's trusted root store. Enable "
                     "online verification in Preferences to check the EU Trusted List.")


def _revocation_text(status, vc, online: bool) -> tuple[str, str]:
    rd = status.revocation_details
    if rd is not None:
        when = rd.revocation_date.strftime("%Y-%m-%d %H:%M") if rd.revocation_date else "?"
        reason = getattr(rd.revocation_reason, "human_friendly", "") or ""
        return ERROR, f"REVOKED on {when}" + (f" ({reason})" if reason else "") + "."
    if not online:
        return WARNING, "Not checked (online verification is off)."
    if not status.trusted:
        return WARNING, "Not checked: the certificate chain isn't trusted."
    sources = []
    if vc.ocsps:
        sources.append("OCSP")
    if vc.crls:
        sources.append("CRL")
    if sources:
        return OK, "Not revoked (checked online via " + " and ".join(sources) + ")."
    if vc.soft_fail_exceptions:
        return WARNING, ("Could not be checked: "
                         + "; ".join(str(e) for e in vc.soft_fail_exceptions[:2]))
    return WARNING, "Could not be checked: no revocation information available."


def _qualification_text(q) -> tuple[str, str]:
    from pyhanko.sign.validation.qualified.tsp import QcCertType

    st = q.status
    if not st.qualified:
        return WARNING, "Not a qualified certificate according to the EU Trusted List."
    qscd = st.qc_key_security.is_qscd
    svc = q.service_definition.base_info.service_name if q.service_definition else ""
    suffix = f" Listed service: {svc}." if svc else ""
    if st.qc_type == QcCertType.QC_ESIGN:
        if qscd:
            return OK, ("Qualified electronic signature (QES): qualified certificate, "
                        "key on a qualified signature creation device." + suffix)
        return OK, ("Advanced electronic signature with a qualified certificate "
                    "(key not on a qualified device)." + suffix)
    if st.qc_type == QcCertType.QC_ESEAL:
        kind = "Qualified electronic seal" if qscd else "Advanced electronic seal with a qualified certificate"
        return OK, kind + "." + suffix
    return WARNING, f"Qualified certificate of type {st.qc_type.name}." + suffix


# ----- validation ------------------------------------------------------------------

_KU = KeyUsageConstraints(key_usage={"non_repudiation", "digital_signature"})


def _contexts(registry, online: bool):
    """Candidate (label, signer_vc, ts_vc, uses_tl) setups, in order of preference."""
    setups = []
    if registry is not None:
        from pyhanko.sign.validation.qualified.tsp import TSPTrustManager

        def tl_vc():
            return ValidationContext(trust_manager=TSPTrustManager(registry),
                                     allow_fetching=online, revocation_mode="soft-fail")
        setups.append(("EU Trusted List", tl_vc(), tl_vc(), True))

    def sys_vc():
        return ValidationContext(trust_roots=system_roots(), allow_fetching=online,
                                 revocation_mode="soft-fail")
    setups.append(("system root store", sys_vc(), sys_vc(), False))
    return setups


def _validate_signature(sig, info: SignatureInfo, registry, online: bool):
    status = vc = label = None
    uses_tl = False
    for label, svc, tsvc, uses_tl in _contexts(registry, online):
        status = validate_pdf_signature(sig, signer_validation_context=svc,
                                        ts_validation_context=tsvc, key_usage_settings=_KU)
        vc = svc
        if status.trusted or not status.intact or not status.valid:
            break

    tsv = status.timestamp_validity
    if tsv is not None:
        info.signing_time = tsv.timestamp
        info.time_source = "trusted timestamp"
        ok = tsv.valid and tsv.intact
        txt = f"Timestamped by {_name(tsv.signing_cert.subject)}"
        if not ok:
            txt += " (timestamp is INVALID)"
        elif not tsv.trusted:
            txt += " (timestamp authority not trusted)"
        elif uses_tl and tsv.validation_path is not None:
            try:
                from pyhanko.sign.validation.qualified.assess import QualificationAssessor
                q = QualificationAssessor(registry).check_entity_cert_qualified(
                    tsv.validation_path)
                if q.status.qualified:
                    txt += " (qualified timestamp)"
            except Exception as e:
                log.info("TSA qualification failed: %r", e)
        info.timestamp = txt + "."
    else:
        info.signing_time = status.signer_reported_dt or sig.self_reported_timestamp
        info.time_source = "signer's computer clock"
        info.timestamp = "No trusted timestamp; the time comes from the signer's computer."

    info.md_algorithm = (status.md_algorithm or "").upper().replace("SHA", "SHA-")

    q_verdict = None
    if uses_tl and status.trusted and status.validation_path is not None:
        try:
            from pyhanko.sign.validation.qualified.assess import QualificationAssessor
            q = QualificationAssessor(registry).check_entity_cert_qualified(
                status.validation_path, moment=info.signing_time)
            q_verdict, info.qualification = _qualification_text(q)
        except Exception as e:
            log.info("qualification assessment failed: %r", e)
            info.qualification = f"Could not be assessed: {e}"
    elif online and registry is not None:
        info.qualification = "Not qualified: the issuer is not on the EU Trusted List."

    _fill_verdict(info, status, vc, label, online, q_verdict)


def _fill_verdict(info, status, vc, source, online, q_verdict):
    if not status.intact:
        info.verdict, info.headline = ERROR, "Signature is INVALID"
        info.integrity = "The signed content was altered: the document's hash doesn't match."
        info.changes = "The signed content has been tampered with."
        return
    if not status.valid:
        info.verdict, info.headline = ERROR, "Signature is INVALID"
        info.integrity = "The cryptographic signature doesn't verify against the certificate."
        return
    info.integrity = "The signature is cryptographically valid and the signed content is intact."
    ch_v, info.changes = _changes_text(status)
    tr_v, info.trust = _trust_text(status, source, online)
    rv_v, info.revocation = _revocation_text(status, vc, online)

    if rv_v == ERROR:
        info.verdict, info.headline = ERROR, "Signer's certificate is revoked"
        return
    if ch_v == ERROR:
        info.verdict, info.headline = ERROR, "Document was modified after signing"
        return
    worst = max((ch_v, tr_v, rv_v), key=_RANK.index)
    info.verdict = worst
    qes = q_verdict == OK and info.qualification.startswith("Qualified electronic signature")
    if worst == OK:
        info.headline = ("Qualified electronic signature is valid" if qes
                         else "Signature is valid")
    elif tr_v != OK:
        info.headline = "Signature is valid, signer identity not verified"
    elif ch_v == WARNING:
        info.headline = "Signature is valid, document annotated after signing"
    elif rv_v != OK:
        info.headline = "Signature is valid, revocation status unknown"
    else:
        info.headline = "Signature is valid, with warnings"


def _validate_doc_timestamp(sig, info: SignatureInfo, registry, online: bool):
    for label, _, tsvc, uses_tl in _contexts(registry, online):
        status = validate_pdf_timestamp(sig, validation_context=tsvc)
        if status.trusted or not status.intact or not status.valid:
            break
    info.signing_time = status.timestamp
    info.time_source = "document timestamp"
    if not (status.intact and status.valid):
        info.verdict, info.headline = ERROR, "Timestamp is INVALID"
        info.integrity = "The timestamp doesn't match the document."
        return
    info.integrity = "The timestamp is cryptographically valid and the content is intact."
    ch_v, info.changes = _changes_text(status)
    tr_v = OK if status.trusted else WARNING
    info.trust = (f"The timestamp authority is trusted ({label})." if status.trusted
                  else "The timestamp authority is not trusted.")
    info.verdict = max((ch_v, tr_v), key=_RANK.index)
    info.headline = "Document timestamp is valid" if info.verdict == OK else \
        "Document timestamp, with warnings"


def inspect(path: str, online: bool = False) -> InspectResult:
    with open(path, "rb") as f:
        data = f.read()
    reader = PdfFileReader(io.BytesIO(data), strict=False)
    sigs = list(reader.embedded_signatures)
    locations = _widget_locations(path)

    registry, tl_note = None, ""
    if online and sigs:
        terr = _territories_for(sigs)
        if terr:
            try:
                registry, errs = load_trusted_list(terr)
                tl_note = ("EU Trusted List loaded for " + ", ".join(sorted(terr)) + "."
                           + (f" {len(errs)} problem(s) while loading." if errs else ""))
                for e in errs:
                    log.info("trusted list: %s", e)
            except Exception as e:
                log.info("EU trusted list unavailable: %r", e)
                tl_note = f"The EU Trusted List could not be loaded: {e}"
        else:
            tl_note = "No signer from an EU/EEA country; the EU Trusted List was not needed."

    results = []
    for sig in sigs:
        is_ts = sig.sig_object_type == "/DocTimeStamp"
        info = SignatureInfo(field_name=sig.field_name or "",
                             kind="timestamp" if is_ts else "signature")
        so = sig.sig_object
        info.reason = str(so.get("/Reason", "") or "")
        info.location = str(so.get("/Location", "") or "")
        info.contact = str(so.get("/ContactInfo", "") or "")
        loc = locations.get(info.field_name)
        if loc:
            info.page, info.rect = loc
        try:
            cert = sig.signer_cert
            info.signer = _name(cert.subject)
            info.cert = _cert_details(cert)
            info.chain = [_name(c.subject) for c in sig.other_embedded_certs]
        except Exception as e:
            info.signer = str(so.get("/Name", "") or "Unknown")
            info.error = f"Cannot read the signer's certificate: {e}"
        try:
            if is_ts:
                _validate_doc_timestamp(sig, info, registry, online)
            else:
                _validate_signature(sig, info, registry, online)
        except Exception as e:
            log.info("validation of %s failed: %r", info.field_name, e)
            info.verdict = ERROR
            info.headline = "The signature could not be validated"
            info.integrity = str(e) or type(e).__name__
        results.append(info)
    return InspectResult(results, online, tl_note)
