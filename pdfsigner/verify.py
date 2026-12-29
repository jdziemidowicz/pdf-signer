"""Inspect and validate signatures already present in a PDF.

Offline mode checks integrity and trust against the system root store.
Online mode additionally uses the EU Trusted List (eIDAS) as a trust source,
assesses whether signatures are qualified, and checks certificate revocation
through OCSP/CRL.
Certificates that have expired since are validated as of the time a trusted
timestamp proves, with the revocation data embedded in the document.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import logging
import os
import pickle
import re
import threading
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pymupdf
from asn1crypto import pem, x509
from pyhanko.sign.diff_analysis import ModificationLevel
from pyhanko.sign.validation import validate_pdf_signature, validate_pdf_timestamp
from pyhanko.sign.validation.settings import KeyUsageConstraints
from pyhanko.sign.validation.status import SignatureCoverageLevel
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.fetchers.api import FetcherBackend, OwnedFetcherBackend
from pyhanko_certvalidator.registry import SimpleTrustManager, TrustManager

from . import encryption, keyinfo
from .config import check_unchanged, write_atomic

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
    from pyhanko_certvalidator.authority import AuthorityWithCert
    from pyhanko_certvalidator.path import ValidationPath
    original = ValidationPath.truncate_to_issuer_and_append

    def truncate_to_issuer_and_append(self, cert):
        root = self.trust_anchor.authority
        if isinstance(root, AuthorityWithCert) and root.certificate.dump() == cert.dump():
            return ValidationPath(self.trust_anchor, interm=[], leaf=None)
        return original(self, cert)

    ValidationPath.truncate_to_issuer_and_append = truncate_to_issuer_and_append


_patch_non_root_anchor_revocation()


def _patch_linearized_coverage():
    """Don't report signatures in linearized ("Fast Web View") files as
    covering only part of a revision.

    A linearized file has two cross-reference sections from the same save:
    the first-page one near the start of the file, and the main one. pyHanko
    counts the first-page section as a later revision, so for a signature
    made in such a save it compares the startxref at the end of the signed
    bytes (pointing to the first-page section) with the main section's and
    reports CONTIGUOUS_BLOCK_FROM_START: "the document was modified".
    Acrobat signs files like this and reports them as fine.

    Fix: when pyHanko finds that coverage, check whether the signed bytes end
    exactly at the end of a later revision (its startxref and %%EOF are
    there, and every cross-reference section up to it lies inside the signed
    bytes). That is complete coverage of that revision, so treat it as
    ENTIRE_REVISION and compare later changes against it.
    """
    import os

    from pyhanko.pdf_utils import misc
    from pyhanko.pdf_utils.reader import process_data_at_eof
    from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature

    original = EmbeddedPdfSignature.evaluate_signature_coverage

    def evaluate_signature_coverage(self):
        level = original(self)
        if level != SignatureCoverageLevel.CONTIGUOUS_BLOCK_FROM_START:
            return level
        try:
            xrefs, stream = self.reader.xrefs, self.reader.stream
            _, len1, start2, len2 = self.byte_range
            signed_len = start2 + len2
            stream.seek(signed_len)
            startxref = process_data_at_eof(stream)
            for rev in range(self.signed_revision + 1, xrefs.total_revisions):
                if xrefs.get_startxref_for_revision(rev) != startxref:
                    continue
                if all(xrefs.get_xref_container_info(r).end_location <= signed_len
                       for r in range(rev + 1)):
                    log.info("%s: signature covers revision %d of a linearized file",
                             self.field_name, rev)
                    self.signed_revision = rev
                    return SignatureCoverageLevel.ENTIRE_REVISION
        except (misc.PdfReadError, ValueError, KeyError, OSError) as e:
            log.info("linearized coverage check failed: %r", e)
        finally:
            self.reader.stream.seek(0, os.SEEK_SET)
        return level

    EmbeddedPdfSignature.evaluate_signature_coverage = evaluate_signature_coverage


_patch_linearized_coverage()


def _patch_skipped_object_numbers():
    """Don't report a document as modified because a later signature uses
    object numbers that earlier revisions skipped.

    pyHanko leaves one object number unused in every revision it writes.
    Other signing tools (e.g. poppler's pdfsig) give such free numbers to the
    objects they add, which is allowed. When comparing revisions, though,
    pyHanko only accepts an object as new if its number is at or above the
    old revision's /Size, so it can't explain the new signature field and
    reports a suspicious modification.

    Fix: also accept a number below /Size if no revision so far has defined
    or freed it, and nothing in the old revision refers to it. The last
    condition matters: a reference to a missing object means null, so
    defining that object later would change the signed content.
    """
    from pyhanko.pdf_utils.reader import HistoricalResolver

    original = HistoricalResolver.is_ref_unassignable

    def is_ref_unassignable(self, ref):
        if original(self, ref):
            return True
        xrefs = self.reader.xrefs
        for rev in range(self.revision + 1):
            if ref.idnum in xrefs.get_xref_data(rev).freed:
                return False
            if any(r.idnum == ref.idnum
                   for r in xrefs.explicit_refs_in_revision(rev)):
                return False
        return not self._get_usages_of_ref(ref)

    HistoricalResolver.is_ref_unassignable = is_ref_unassignable


_patch_skipped_object_numbers()


def _patch_repeated_free_entries():
    """Don't report a document as modified because a later save lists object
    numbers as free that were not in use anyway.

    Some signing services (e.g. Autenti) repeat old free entries in the
    cross-reference table of each save, or add free entries for numbers that
    were never used. pyHanko takes every free entry for a deleted object and
    reports a suspicious modification.

    Fix: leave out free entries for numbers that had no object, in any
    generation, just before that revision. They resolve to null before and
    after, so nothing changes. Freeing an object that exists is still reported.
    """
    from pyhanko.pdf_utils.reader import HistoricalResolver

    original_freed = HistoricalResolver.refs_freed_in_revision
    original_explicit = HistoricalResolver.explicit_refs_in_revision

    def defines(data, idnum):
        return idnum in data.standard_xrefs or idnum in data.xrefs_in_objstm

    def was_in_use(xrefs, idnum, revision):
        for rev in range(revision - 1, -1, -1):
            data = xrefs.get_xref_data(rev)
            hybrid = data.hybrid.xref_data if data.hybrid is not None else None
            if defines(data, idnum) or (hybrid is not None and defines(hybrid, idnum)):
                return True
            if idnum in data.freed:
                return False
        return False

    def no_op_frees(self):
        xrefs = self.reader.xrefs
        data = xrefs.get_xref_data(self.revision)
        # In a hybrid file, a free entry can hide an object that is defined
        # in the hybrid stream of the same save, so it does mean something.
        if data.hybrid is not None:
            return set()
        return {ref for ref in original_freed(self)
                if not defines(data, ref.idnum)
                and not was_in_use(xrefs, ref.idnum, self.revision)}

    def refs_freed_in_revision(self):
        return original_freed(self) - no_op_frees(self)

    def explicit_refs_in_revision(self):
        return original_explicit(self) - no_op_frees(self)

    HistoricalResolver.refs_freed_in_revision = refs_freed_in_revision
    HistoricalResolver.explicit_refs_in_revision = explicit_refs_in_revision


_patch_repeated_free_entries()


def _patch_signature_field_tags():
    """Don't report a tagged document as modified because a later signature
    added accessibility tags for its own field.

    In a tagged PDF, iText (used by e.g. Autenti) adds a /Form structure
    element for each new signature field or document timestamp, lists it in the
    structure tree's /ParentTree and sets /Tabs and /StructParents on the page.
    None of this is visible, but pyHanko has no rule for it.

    Fix: accept a change to the structure tree if all it does is add such
    elements for signature fields that are new themselves, and accept the two
    page entries if the page didn't have them. Any other change to the tags is
    left unexplained, so it is still reported.
    """
    from pyhanko.pdf_utils import generic, misc
    from pyhanko.sign.diff_analysis import policies
    from pyhanko.sign.diff_analysis.policy_api import SuspiciousModification
    from pyhanko.sign.diff_analysis.rules import form_field_rules
    from pyhanko.sign.diff_analysis.rules_api import ReferenceUpdate, WhitelistRule

    same = policies._is_id

    class Unexpected(Exception):
        pass

    def require(condition):
        if not condition:
            raise Unexpected

    def raw(obj, key):
        return obj.raw_get(key) if key in obj else None

    def same_except(old, new, ignored):
        return (isinstance(old, generic.DictionaryObject)
                and isinstance(new, generic.DictionaryObject)
                and old.keys() - ignored == new.keys() - ignored
                and all(same(old.raw_get(k), new.raw_get(k)) for k in old.keys() - ignored))

    def number_tree(node):
        """The entries of a number tree, and the references of its nodes."""
        entries, refs = {}, set()

        def walk(node):
            if isinstance(node, generic.IndirectObject):
                require(node.reference not in refs)
                refs.add(node.reference)
                node = node.get_object()
            require(isinstance(node, generic.DictionaryObject)
                    and node.keys() <= {"/Nums", "/Kids", "/Limits"})
            nums, kids = node.get("/Nums", []), node.get("/Kids", [])
            require(isinstance(nums, list) and isinstance(kids, list) and len(nums) % 2 == 0)
            for i in range(0, len(nums), 2):
                key = nums[i]
                require(isinstance(key, int) and key not in entries)
                entries[key] = nums.raw_get(i + 1)
            for i in range(len(kids)):
                kid = kids.raw_get(i)
                require(isinstance(kid, generic.IndirectObject))
                walk(kid)

        if node is not None:
            walk(node)
        return entries, refs

    def children(element):
        """An element's /K as a list, and the array's reference if indirect."""
        k = raw(element, "/K")
        if k is None:
            return [], None
        target = k.get_object() if isinstance(k, generic.IndirectObject) else k
        if isinstance(target, generic.ArrayObject):
            ref = k.reference if isinstance(k, generic.IndirectObject) else None
            return [target.raw_get(i) for i in range(len(target))], ref
        return [k], None

    class SignatureFieldTagRule(WhitelistRule):
        def apply(self, old, new):
            try:
                refs = self._explained(old, new)
            except (Unexpected, misc.PdfError, KeyError, TypeError, RecursionError):
                return
            for ref in refs:
                yield ReferenceUpdate(ref)

        def _explained(self, old, new):
            root = raw(new.root, "/StructTreeRoot")
            if (not isinstance(root, generic.IndirectObject)
                    or raw(old.root, "/StructTreeRoot") != root):
                return set()
            root_ref = root.reference
            explained = set()
            added = {}  # new element -> the /StructParent key of its field

            def check_parent(ref):
                """Only elements for new signature fields were appended."""
                before, after = old.get_object(ref), new.get_object(ref)
                ignored = {"/K"}
                if ref == root_ref:
                    ignored |= {"/ParentTree", "/ParentTreeNextKey"}
                require(same_except(before, after, ignored))
                old_kids, old_array = children(before)
                new_kids, new_array = children(after)
                require(len(new_kids) >= len(old_kids)
                        and all(map(same, old_kids, new_kids)))
                if new_array is not None:
                    require(new_array == old_array or old.is_ref_unassignable(new_array))
                    explained.add(new_array)
                for kid in new_kids[len(old_kids):]:
                    require(isinstance(kid, generic.IndirectObject))
                    check_added(kid.reference, ref)
                explained.add(ref)

            def check_added(ref, parent):
                element = new.get_object(ref)
                require(old.is_ref_unassignable(ref) and ref not in added
                        and isinstance(element, generic.DictionaryObject)
                        and element.keys() <= {"/Type", "/S", "/P", "/Pg", "/K"}
                        and element.get("/Type", "/StructElem") == "/StructElem"
                        and element["/S"] == "/Form"
                        and element.raw_get("/P").reference == parent)
                link = element.raw_get("/K")
                require(isinstance(link, generic.DictionaryObject)
                        and link.keys() <= {"/Type", "/Obj", "/Pg"}
                        and link["/Type"] == "/OBJR")
                field_ref = link.raw_get("/Obj")
                require(isinstance(field_ref, generic.IndirectObject)
                        and old.is_ref_unassignable(field_ref.reference))
                widget = field_ref.get_object()
                require(widget["/FT"] == "/Sig" and widget["/Subtype"] == "/Widget")
                for holder in (element, link):
                    if "/Pg" in holder:
                        require(holder.raw_get("/Pg") == widget.raw_get("/P"))
                added[ref] = widget["/StructParent"]
                explained.add(ref)

            check_parent(root_ref)
            for ref in new.explicit_refs_in_revision():
                if ref == root_ref or old.is_ref_unassignable(ref):
                    continue
                obj = new.get_object(ref)
                if (isinstance(obj, generic.DictionaryObject)
                        and not isinstance(obj, generic.StreamObject)
                        and "/S" in obj and "/K" in obj and "/P" in obj):
                    check_parent(ref)

            old_root, new_root = old.get_object(root_ref), new.get_object(root_ref)
            old_next = old_root.get("/ParentTreeNextKey", 0)
            new_next = new_root.get("/ParentTreeNextKey", old_next)
            require(isinstance(new_next, int) and new_next >= old_next)
            old_entries, old_nodes = number_tree(raw(old_root, "/ParentTree"))
            new_entries, new_nodes = number_tree(raw(new_root, "/ParentTree"))
            require(old_entries.keys() <= new_entries.keys())
            for node in new_nodes:
                require(node in old_nodes or old.is_ref_unassignable(node))
            explained |= new_nodes
            for key, value in new_entries.items():
                if key not in old_entries:
                    require(isinstance(value, generic.IndirectObject)
                            and added.get(value.reference) == key)
                elif not same(old_entries[key], value):
                    # iText writes a new copy of the array
                    require(same(old_entries[key].get_object(), value.get_object())
                            and isinstance(value.get_object(), generic.ArrayObject))
                    if isinstance(value, generic.IndirectObject):
                        require(old.is_ref_unassignable(value.reference))
                        explained.add(value.reference)
            return explained

    policies.DEFAULT_DIFF_POLICY.global_rules.append(
        SignatureFieldTagRule().as_qualified(ModificationLevel.LTA_UPDATES))

    original = form_field_rules.compare_dicts

    def added_page_entries(old_page, new_page):
        entries = set()
        if "/Tabs" not in old_page and raw(new_page, "/Tabs") == "/S":
            entries.add("/Tabs")
        key = raw(new_page, "/StructParents")
        if "/StructParents" not in old_page and isinstance(key, int):
            # It must not tie the page to tags that were there before
            root = old_page.raw_get("/Parent").get_pdf_handler().root
            if ("/StructTreeRoot" in root and key not in
                    number_tree(raw(root["/StructTreeRoot"], "/ParentTree"))[0]):
                entries.add("/StructParents")
        return entries

    def compare_dicts(old_dict, new_dict, ignored=frozenset(), raise_exc=True):
        # Only pages are compared with /Annots left out
        try:
            return original(old_dict, new_dict, ignored, raise_exc)
        except SuspiciousModification:
            if ignored != {"/Annots"} or not isinstance(new_dict, generic.DictionaryObject):
                raise
            try:
                extra = added_page_entries(old_dict, new_dict)
            except (Unexpected, misc.PdfError, KeyError, TypeError, AttributeError,
                    RecursionError):
                extra = set()
            if not extra:
                raise
            return original(old_dict, new_dict, ignored | extra, raise_exc)

    form_field_rules.compare_dicts = compare_dicts


_patch_signature_field_tags()


def _patch_non_text_name_attributes():
    """Let asn1crypto compare and show names with attributes that aren't plain
    text.

    Its comparison only handles strings, and fails with a TypeError for e.g.
    postalAddress (2.5.4.16, a list of lines), which some company seal
    certificates have. Compare such values by their encoding instead. Prepared
    text always starts with a space, so the two can't be confused. For display,
    join the lines with commas.
    """
    original = x509.NameTypeAndValue.prepped_value.fget

    def prepped_value(self):
        if self._prepped is None and not isinstance(self["value"].native, str):
            self._prepped = "#" + self["value"].dump().hex()
        return original(self)

    x509.NameTypeAndValue.prepped_value = property(prepped_value)

    original_humanize = x509.Name._recursive_humanize

    def humanize(self, value):
        text = original_humanize(self, value)
        if isinstance(text, dict):  # a sequence asn1crypto has no definition for
            text = ", ".join(str(line) for line in text.values())
        return text if isinstance(text, str) else str(text)

    x509.Name._recursive_humanize = humanize
    x509.NameType._map.setdefault("2.5.4.16", "Postal Address")


_patch_non_text_name_attributes()


def _patch_vri_keys():
    """Make add_validation_info() write VRI entries under the right key.

    The key is the SHA-1 of the signature's binary contents. pyHanko uses that
    when signing, but when adding data to an existing signature it hashes the
    contents' hexadecimal text, so the entry matches no signature. CMS data is
    never all hex digits (its second byte is a length above 0x7f), so the text
    can be told apart and decoded first.
    """
    from pyhanko.sign.validation.dss import DocumentSecurityStore

    original = DocumentSecurityStore.sig_content_identifier

    def sig_content_identifier(contents):
        if re.fullmatch(rb"(?:[0-9A-Fa-f]{2})+", contents):
            contents = bytes.fromhex(contents.decode("ascii"))
        return original(contents)

    DocumentSecurityStore.sig_content_identifier = staticmethod(sig_content_identifier)


_patch_vri_keys()


# ----- Network guard -------------------------------------------------------------

class BlockedAddress(OSError):
    pass


def _public_ip(ip: str) -> bool:
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def _guarded_socket(addr_info):
    """Socket factory for aiohttp: refuse to connect anywhere but the public
    internet. The certificates in a document name the URLs that validation
    fetches (issuer certificates, OCSP, CRLs), so without this an opened PDF
    could make the app send requests to localhost or the local network.
    Checking the address actually connected to also covers redirects, IP
    literals in URLs and DNS names that resolve to private addresses."""
    import socket
    family, type_, proto, _, sockaddr = addr_info
    if not _public_ip(sockaddr[0]):
        log.info("refusing to connect to non-public address %s", sockaddr[0])
        raise BlockedAddress(f"refusing to connect to non-public address {sockaddr[0]}")
    return socket.socket(family=family, type=type_, proto=proto)


def public_only_session(**kwargs):
    """aiohttp ClientSession that only connects to public addresses."""
    import ssl

    import aiohttp
    import certifi
    ssl_context = ssl.create_default_context(cafile=certifi.where())
    return aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=ssl_context, socket_factory=_guarded_socket),
        **kwargs)


def _patch_fetcher_sessions():
    """Make pyhanko-certvalidator's fetchers (issuer certificates, OCSP, CRL)
    use public_only_session(). The TSA client uses requests and is not
    affected: its URL is configured by the user."""
    from pyhanko_certvalidator.fetchers.aiohttp_fetchers import util
    util._default_session = public_only_session


_patch_fetcher_sessions()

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
    locks: str = ""  # what this signature allows afterwards, if it restricts it
    qes: bool | None = None  # qualified electronic signature; None if not assessed
    # The certificate has expired, and only the signer's own clock says that this
    # was made before that, as a QES. Never a proven one, so qes stays None.
    qes_unproven: bool = False
    modified: bool = False  # the signed content was changed or tampered with
    trust: str = ""
    qualification: str = ""
    revocation: str = ""
    ltv: str = ""
    ltv_missing: bool = False  # embedded validation data is missing or incomplete
    timestamp: str = ""
    format: str = ""  # PAdES (CAdES) or plain PKCS#7, from /SubFilter
    algorithm: str = ""  # key type and size, padding scheme and hash
    # hash the timestamp covers and, for a signature's timestamp, how the
    # authority signed it
    timestamp_algorithm: str = ""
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
    ku = c.key_usage_value
    return CertDetails(
        subject=c.subject.human_friendly,
        issuer=c.issuer.human_friendly,
        serial=format(c.serial_number, "X"),
        not_before=c.not_valid_before,
        not_after=c.not_valid_after,
        key=keyinfo.key_type(c) or "Unknown",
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
                cert = x509.Certificate.load(der)
                # asn1crypto parses on first access, and that isn't thread
                # safe; these objects are shared, so parse them now.
                cert.native
                roots.append(cert)
            except Exception:
                pass
        break
    _roots_cache = roots
    return roots


# ----- EU Trusted List ---------------------------------------------------------

# Loaded trusted lists, by set of territories: (monotonic time, pickled
# registry). Parsing and checking the XML takes a second or two even from the
# file cache, and opening a document validates its signatures before the
# Signatures dialog does it again. Each caller gets its own unpickled copy:
# asn1crypto parses certificates lazily, so threads sharing one registry
# corrupt it. Kept for at most an hour, so with the file cache's 24 hours a
# list is never used more than a day after it was fetched.
_TL_MEMORY_MAX_AGE = 3600
_tl_memory: dict[frozenset[str], tuple[float, bytes]] = {}
_tl_lock = threading.Lock()  # one load at a time; others wait and reuse it


def load_trusted_list(territories: set[str]):
    """Fetch (or read from cache) and verify the EU LOTL and the national
    trusted lists of `territories`. Returns (registry, error strings)."""
    key = frozenset(territories)
    with _tl_lock:
        hit = _tl_memory.get(key)
        if hit and time.monotonic() - hit[0] < _TL_MEMORY_MAX_AGE:
            return pickle.loads(hit[1]), []
        registry, errors = _load_trusted_list(territories)
        # A partial load (some list failed) is retried next time.
        if errors:
            _tl_memory.pop(key, None)
        else:
            _tl_memory[key] = (time.monotonic(), pickle.dumps(registry))
        return registry, errors


def _load_trusted_list(territories: set[str]):
    import aiohttp
    from pyhanko.sign.validation.qualified import eutl_fetch

    EUTL_CACHE.mkdir(parents=True, exist_ok=True)
    cache = eutl_fetch.FileSystemTLCache(EUTL_CACHE, EUTL_MAX_AGE)

    async def run():
        timeout = aiohttp.ClientTimeout(total=60)
        async with public_only_session(timeout=timeout) as client:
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


def _tl_trust_manager(registry):
    """Trust manager for the EU Trusted List that also accepts timestamp
    authorities listed by their issuing CA. pyHanko's own only offers CA/QC
    services as issuers, so a timestamp certificate issued by a CA listed as
    TSA/QTST (e.g. Sectigo's) had no path. Such a CA is only trusted to issue
    timestamping certificates."""
    from pyhanko.sign.validation.qualified.tsp import TSPTrustManager

    class _TLTrustManager(TSPTrustManager):
        def find_potential_issuers(self, cert):
            yield from super().find_potential_issuers(cert)
            eku = cert.extended_key_usage_value
            if eku is None or "time_stamping" not in eku.native:
                return
            cas = set(self.tsp_registry.known_certificate_authorities)
            for authority in self.tsp_registry.known_timestamp_authorities:
                if authority not in cas and authority.is_potential_issuer_of(cert):
                    anchor = self.as_trust_anchor(authority)
                    if anchor:
                        yield anchor

    return _TLTrustManager(registry)


def _timestamp_qualified(registry, tsv) -> bool:
    """Whether a trusted timestamp comes from a service that was listed as
    qualified (TSA/QTST, granted) at the time of the timestamp. pyHanko's
    QualificationAssessor doesn't fit: it looks for QcStatements, which
    timestamp certificates needn't have."""
    from pyhanko.sign.validation.qualified.tsp import QTSTServiceInformation
    from pyhanko_certvalidator.authority import AuthorityWithCert

    authorities = [AuthorityWithCert(tsv.signing_cert),
                   *tsv.validation_path.iter_authorities()]
    return any(isinstance(sd, QTSTServiceInformation)
               for a in authorities
               for sd in registry.applicable_service_definitions(a, tsv.timestamp))


# ----- long-term validation (LTV) ------------------------------------------------

class AnyTrustManager(TrustManager):
    """Trusts what any of the wrapped trust managers trusts (EU Trusted List
    and the system root store together)."""

    def __init__(self, managers):
        self.managers = managers

    def as_trust_anchor(self, authority):
        for m in self.managers:
            anchor = m.as_trust_anchor(authority)
            if anchor is not None:
                return anchor
        return None

    def find_potential_issuers(self, cert):
        for m in self.managers:
            yield from m.find_potential_issuers(cert)


def _combined_trust(registry) -> AnyTrustManager:
    """Trusts the EU Trusted List (if `registry` isn't None) and the system roots."""
    managers = [] if registry is None else [_tl_trust_manager(registry)]
    return AnyTrustManager([*managers, SimpleTrustManager.build(trust_roots=system_roots())])


def _timestamper_certs(timestamper) -> list[x509.Certificate]:
    """Certificates a timestamp server puts in its tokens (from a test
    request, which pyHanko caches); empty if it can't be reached."""
    try:
        token = asyncio.run(timestamper.async_dummy_response("sha256"))
        return [c.chosen for c in token["content"]["certificates"] if c.name == "certificate"]
    except Exception as e:
        log.info("timestamp server's certificates unavailable: %r", e)
        return []


def ltv_context_factory(certs, territories=(), timestamper=None):
    """Return a function that makes fresh ValidationContexts for collecting
    long-term validation data about `certs` (and their timestamps).

    They trust the EU Trusted List (for the EU countries of the issuers, of
    `timestamper`'s certificates, and `territories`) and
    the system roots, fetch missing certificates and revocation data, and fail
    when revocation data that should exist can't be obtained. A new context
    is needed per operation: each run closes its network sessions."""
    certs = list(certs)
    if timestamper is not None:  # may be in another country than the signer
        certs += _timestamper_certs(timestamper)
    terr = {c for c in (_country(x.issuer) for x in certs if x is not None)
            if c in EU_TERRITORIES} | set(territories)
    registry = None
    if terr:
        try:
            registry, errs = load_trusted_list(terr)
            for e in errs:
                log.info("trusted list: %s", e)
        except Exception as e:
            log.info("EU trusted list unavailable: %r", e)

    def make() -> ValidationContext:
        return ValidationContext(trust_manager=_combined_trust(registry),
                                 other_certs=system_roots(),
                                 allow_fetching=True, revocation_mode="hard-fail")
    return make


def signing_key_usage(cert: x509.Certificate) -> set[str]:
    ku = cert.key_usage_value
    names = set(ku.native) if ku else set()
    return {"non_repudiation"} if "non_repudiation" in names else {"digital_signature"}


class _TSAProblem(Exception):
    pass


def check_ltv(make_context, cert: x509.Certificate, chain=(), timestamper=None
              ) -> tuple[str | None, list[x509.Certificate]]:
    """Validate `cert` (and the timestamp server's certificate) online the way
    LTV embedding will. Returns (problem, intermediates): problem is None if it
    works, otherwise a short explanation; intermediates are the CA
    certificates between `cert` and its root (not the root itself)."""
    from pyhanko_certvalidator import CertificateValidator
    from pyhanko_certvalidator.errors import PathBuildingError

    vc = make_context()
    intermediates: list[x509.Certificate] = []

    async def run():
        try:
            v = CertificateValidator(cert, intermediate_certs=list(chain),
                                     validation_context=vc)
            path = await v.async_validate_usage(signing_key_usage(cert))
            intermediates.extend(
                c for c in path.iter_certs(include_root=True)
                if c.dump() != cert.dump() and c.self_signed == "no")
            if timestamper is not None:
                try:
                    async for _ in timestamper.validation_paths(vc):
                        pass
                except Exception as e:
                    raise _TSAProblem(str(e) or type(e).__name__) from e
        finally:
            await vc.aclose()

    try:
        asyncio.run(run())
    except _TSAProblem as e:
        return f"the timestamp server's certificate couldn't be validated ({e})", intermediates
    except PathBuildingError:
        return ("the certificate isn't issued by a trusted CA (EU Trusted List or "
                "this computer's root certificates)"), []
    except Exception as e:
        msg = str(e) or type(e).__name__
        if "self-signed" in msg:
            msg = "the certificate is self-signed and not issued by a trusted CA"
        return msg, []
    return None, intermediates


def _sig_docmdp(sig):
    try:
        return sig.docmdp_level
    except Exception:
        return None


def locking_signer(reader) -> str | None:
    """If a signature in the document forbids all further changes (a
    certification or a "lock document" signature with DocMDP permission 1),
    return who made it (or the field name); otherwise None. Adding validation
    data or document timestamps is still allowed, but not another signature."""
    from pyhanko.sign.fields import MDPPerm

    for sig in reader.embedded_signatures:
        if sig.sig_object_type == "/DocTimeStamp":
            continue
        if _sig_docmdp(sig) == MDPPerm.NO_CHANGES:
            try:
                return _name(sig.signer_cert.subject) or sig.field_name
            except Exception:
                return sig.field_name or "an earlier signer"
    return None


def empty_signature_fields(reader, data: bytes,
                           password: str | None = None) -> list[tuple[str, int | None]]:
    """(name, 0-based page or None) of each signature field that the author
    prepared and nobody has signed yet."""
    from pyhanko.sign.fields import enumerate_sig_fields

    names = [name for name, _, _ in enumerate_sig_fields(reader, filled_status=False)]
    if not names:
        return []  # the usual case: don't go through all the pages
    locations = _widget_locations(data, password)
    return [(name, locations[name][0] if name in locations else None) for name in names]


def _has_vri_entry(reader, sig) -> bool:
    """Whether the document already has a VRI entry for `sig`. Replacing one
    counts as modifying the document for the signatures made after it."""
    from pyhanko.sign.validation.dss import DocumentSecurityStore
    from pyhanko.sign.validation.errors import NoDSSFoundError
    try:
        entries = DocumentSecurityStore.read_dss(reader).vri_entries
    except NoDSSFoundError:
        return False
    return DocumentSecurityStore.sig_content_identifier(sig.pkcs7_content) in entries


def add_ltv(path: str, output_path: str, data: bytes | None = None,
            password: str | None = None) -> list[str]:
    """Add long-term validation data (certificates, OCSP responses, CRLs) for
    every signature in `path`, writing the result to `output_path`. `data` is
    the document as shown to the user; raises if `path` holds anything else.
    `password` opens it if it is encrypted.
    Returns notes about signatures that couldn't be covered."""
    from pyhanko.sign.validation import add_validation_info

    if data is None:
        with open(path, "rb") as f:
            data = f.read()
    original = data
    check_unchanged(path, original)
    reader = encryption.open_reader(data, password)
    sigs = list(reader.embedded_signatures)
    if not sigs:
        raise RuntimeError("This document isn't signed")
    certs = []
    for sig in sigs:
        try:
            certs.append(sig.signer_cert)
            certs.extend(sig.other_embedded_certs)
        except Exception:
            pass
    make = ltv_context_factory(certs, _territories_for(sigs))

    notes, added = [], 0
    for i in range(len(sigs)):
        reader = encryption.open_reader(data, password)
        sig = reader.embedded_signatures[i]
        label = sig.field_name or f"signature {i + 1}"
        try:
            out = add_validation_info(sig, make(), output=io.BytesIO(),
                                      add_vri_entry=not _has_vri_entry(reader, sig))
            data = out.getvalue()
            added += 1
        except Exception as e:
            log.info("LTV for %s failed: %r", label, e)
            notes.append(f"{label}: {e}")
    if not added:
        raise RuntimeError("No validation data could be added. " + "; ".join(notes))

    check_unchanged(path, original)  # fetching can take a while
    write_atomic(output_path, data)
    return notes


# ----- helpers ---------------------------------------------------------------------

def _widget_locations(data: bytes, password: str | None = None) -> dict[str, tuple[int, tuple]]:
    locs = {}
    try:
        doc = pymupdf.open(stream=data)
        if doc.needs_pass:
            doc.authenticate(password or "")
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


def _trust_text(status, source: str, online: bool, at: datetime | None) -> tuple[str, str]:
    if status.trusted and at is not None:
        return OK, (f"The signer's certificate is trusted ({source}). It has expired since, "
                    f"but a trusted timestamp proves that the signature existed on "
                    f"{at:%Y-%m-%d}, when it was valid.")
    if status.trusted:
        return OK, f"The signer's certificate is trusted ({source})."
    if status.revocation_details is not None:
        return ERROR, "The signer's certificate has been revoked."
    indic = getattr(status, "trust_problem_indic", None)
    name = getattr(indic, "name", "") if indic else ""
    if "REVOKED" in name:
        return ERROR, "The signer's certificate has been revoked."
    if "EXPIRED" in name or "OUT_OF_BOUNDS" in name:
        return WARNING, ("The signer's certificate has expired, and no trusted timestamp "
                         "proves that the signature was made before that.")
    if status.validation_path is not None:
        return WARNING, (f"The issuer is known ({source}), but the signer's certificate "
                         "couldn't be validated.")
    if online:
        return WARNING, ("The issuer is neither on the EU Trusted List nor in this "
                         "computer's trusted root store.")
    return WARNING, ("The issuer is not in this computer's trusted root store. Enable "
                     "online verification in Preferences to check the EU Trusted List.")


def _revocation_problem(status, vc) -> str | None:
    """Why the revocation status of the signer's chain isn't certain, or None
    if it was checked.

    Validation runs in soft-fail mode, so a trusted status doesn't mean that
    revocation was checked, and the responses in `vc` may be about another
    certificate in the chain or may have been rejected. Validate the path
    again with only the data already fetched, and insist on an answer for
    every certificate that names an OCSP or CRL service."""
    from pyhanko_certvalidator.util import get_declared_revinfo
    from pyhanko_certvalidator.validate import async_validate_path

    if not any(get_declared_revinfo(status.signing_cert)):
        return "the certificate doesn't name an OCSP or CRL service"
    if not vc.ocsps and not vc.crls:
        return ("; ".join(str(e) for e in vc.soft_fail_exceptions[:2])
                or "no revocation information available")
    past = vc.timing_params.timing_info.point_in_time_validation
    strict = ValidationContext(
        trust_manager=vc.path_builder.trust_manager, other_certs=list(vc.certificate_registry),
        ocsps=vc.ocsps, crls=vc.crls, allow_fetching=False, revocation_mode="hard-fail",
        moment=vc.moment if past else None, retroactive_revinfo=vc.retroactive_revinfo)
    try:
        asyncio.run(async_validate_path(strict, status.validation_path))
    except Exception as e:
        log.info("revocation not confirmed: %r", e)
        return ("; ".join(str(x) for x in vc.soft_fail_exceptions[:2])
                or str(e) or type(e).__name__)
    return None


def _revocation_text(status, vc, online: bool, at: datetime | None) -> tuple[str, str]:
    rd = status.revocation_details
    if rd is not None:
        when = rd.revocation_date.strftime("%Y-%m-%d %H:%M") if rd.revocation_date else "?"
        reason = getattr(rd.revocation_reason, "human_friendly", "") or ""
        return ERROR, f"REVOKED on {when}" + (f" ({reason})" if reason else "") + "."
    if not online and at is None:
        return WARNING, "Not checked (online verification is off)."
    if _expired(status):
        return WARNING, "Not checked: the certificate has expired."
    if not status.trusted:
        return WARNING, "Not checked: the certificate chain isn't trusted."
    if at is not None and not vc.ocsps and not vc.crls:
        return WARNING, ("Could not be checked: the certificate has expired, and the document "
                         "contains no revocation data that shows its status when signing.")
    problem = _revocation_problem(status, vc)
    if problem:
        return WARNING, f"Could not be checked: {problem.rstrip('.')}."
    sources = [name for name, found in (("OCSP", vc.ocsps), ("CRL", vc.crls)) if found]
    if at is not None:
        return OK, (f"Not revoked on {at:%Y-%m-%d} (checked with the "
                    + " and ".join(sources) + " data embedded in the document).")
    return OK, "Not revoked (checked online via " + " and ".join(sources) + ")."


def _qualification_text(q) -> tuple[bool, str]:
    """(whether it is a qualified electronic signature, text)"""
    from pyhanko.sign.validation.qualified.tsp import QcCertType

    st = q.status
    if not st.qualified:
        return False, "Not a qualified certificate according to the EU Trusted List."
    qscd = st.qc_key_security.is_qscd
    svc = q.service_definition.base_info.service_name if q.service_definition else ""
    suffix = f" Listed service: {svc}." if svc else ""
    if st.qc_type == QcCertType.QC_ESIGN:
        if qscd:
            return True, ("Qualified electronic signature (QES): qualified certificate, "
                          "key on a qualified signature creation device." + suffix)
        return False, ("Advanced electronic signature with a qualified certificate "
                       "(key not on a qualified device)." + suffix)
    if st.qc_type == QcCertType.QC_ESEAL:
        kind = "Qualified electronic seal" if qscd else "Advanced electronic seal with a qualified certificate"
        return False, kind + "." + suffix
    return False, f"Qualified certificate of type {st.qc_type.name}." + suffix


# ----- validation ------------------------------------------------------------------

_KU = KeyUsageConstraints(key_usage={"non_repudiation", "digital_signature"})


@dataclass
class _Archive:
    """Certificates and revocation data embedded in the document (DSS). Anyone
    can add to it, so it only helps to build and check chains: certificates
    aren't trusted because they are here, and the CAs signed the rest."""
    certs: list = field(default_factory=list)
    ocsps: list = field(default_factory=list)
    crls: list = field(default_factory=list)


def _load_archive(reader) -> _Archive:
    from pyhanko.sign.validation.dss import DocumentSecurityStore
    from pyhanko.sign.validation.errors import NoDSSFoundError
    from pyhanko_certvalidator.revinfo.archival import CRLContainer, OCSPContainer

    try:
        vc = DocumentSecurityStore.read_dss(reader).as_validation_context(
            {"trust_roots": [], "allow_fetching": False})
        return _Archive(
            certs=list(vc.certificate_registry),
            ocsps=[c for o in vc.ocsps for c in OCSPContainer.load_multi(o)],
            crls=[CRLContainer(c) for c in vc.crls])
    except NoDSSFoundError:
        return _Archive()
    except Exception as e:
        log.info("cannot read the embedded validation data: %r", e)
        return _Archive()


def _has_revocation_data(cert: x509.Certificate, when: datetime | None,
                         archive: _Archive) -> bool:
    """Whether `archive` holds an OCSP response or CRL about `cert` that says
    something about the time `when`: not outdated by then, and from before the
    certificate expired."""
    def usable(item, next_update):
        issued = item.issuance_date
        return (issued is not None and issued <= cert.not_valid_after
                and (when is None or (next_update or issued) >= when))

    for o in archive.ocsps:
        single = o.extract_single_response()
        if single is None:
            continue
        cert_id = single["cert_id"]
        algo = cert_id["hash_algorithm"]["algorithm"].native
        if (cert_id["serial_number"].native == cert.serial_number
                and cert_id["issuer_name_hash"].native == getattr(cert.issuer, algo, None)
                and usable(o, single["next_update"].native)):
            return True
    return any(c.crl_data.issuer == cert.issuer
               and usable(c, c.crl_data["tbs_cert_list"]["next_update"].native)
               for c in archive.crls)


def _missing_ltv(sig, archive: _Archive) -> list[str]:
    """What the document lacks revocation data for: the certificate of the
    signer, of the timestamp authority, or both. The document's data may cover
    only some of its signatures. The VRI dictionary isn't used to tell, since
    it's optional. CA certificates aren't checked: whether they need revocation
    data depends on which of them is the trust anchor."""
    from pyhanko.sign.general import extract_certificate_info
    from pyhanko.sign.validation.generic_cms import extract_tst_data_iter
    from pyhanko_certvalidator.util import get_declared_revinfo

    when = sig.self_reported_timestamp
    certs = [("signer", sig.signer_cert)]
    for token in extract_tst_data_iter(sig.signer_info, signed=False):
        when = token["encap_content_info"]["content"].parsed["gen_time"].native
        certs.append(("timestamp authority", extract_certificate_info(token).signer_cert))
    if not archive.ocsps and not archive.crls:
        return [who for who, _ in certs]
    return [who for who, cert in certs
            if any(get_declared_revinfo(cert))
            and not _has_revocation_data(cert, when, archive)]


def _fill_ltv(sig, info: SignatureInfo, archive: _Archive):
    try:
        missing = _missing_ltv(sig, archive)
    except Exception as e:
        log.info("cannot tell what validation data %s has: %r", info.field_name, e)
        return
    if not missing:
        info.ltv = ("Included: certificates and revocation data are embedded. Together "
                    "with a trusted timestamp, they let the signature be checked after "
                    "the certificate expires.")
    elif info.kind == "timestamp":
        pass  # normal for the newest document timestamp: nothing comes after it
    elif missing == ["timestamp authority"]:
        info.ltv_missing = True
        info.ltv = ("Incomplete: revocation data for the timestamp authority's certificate "
                    "is missing.")
    else:
        info.ltv_missing = True
        info.ltv = ("Not included: the signature can only be checked while the "
                    "certificate is valid and its issuer's OCSP/CRL services answer.")


@dataclass
class _Past:
    """Validate as of `at`, a time that a trusted timestamp proves, instead
    of now: for certificates that have expired since."""
    at: datetime
    certs: list
    ocsps: list
    crls: list

    @classmethod
    def make(cls, at: datetime, status, archive: _Archive, vc) -> "_Past":
        # CAs may drop expired certificates from their CRLs and OCSP
        # services, so an answer from after the expiry proves nothing.
        limit = status.signing_cert.not_valid_after

        def usable(items):
            return [i for i in items if i.issuance_date and i.issuance_date <= limit]
        return cls(at, archive.certs + list(vc.certificate_registry),
                   usable(archive.ocsps), usable(archive.crls))

    def attempts(self):
        """This, then the same without revocation data: even in soft-fail
        mode, data that is there but inconclusive (out of date, or only about
        other certificates of the same CA) fails the whole chain. The status is
        then unknown, which doesn't make the chain untrusted."""
        yield self
        if self.ocsps or self.crls:
            yield replace(self, ocsps=[], crls=[])


def _settled(status) -> bool:
    """Whether trying again with less revocation data is pointless or wrong."""
    return status.trusted or status.revocation_details is not None


class _SharedFetcherBackend(FetcherBackend):
    """One set of fetchers (issuer certificates, OCSP, CRL) for all the
    validation contexts of one inspect() call, so that what one fetched the
    others reuse: checking several signatures, each against more than one
    trust source, asked the same OCSP responder the same question many times.
    Each context gets it as its own (OwnedFetcherBackend) and closes the
    HTTP session when its asyncio.run ends; the next context opens a new one,
    as a session belongs to the event loop that made it. The answers stay."""

    def __init__(self):
        from pyhanko_certvalidator.fetchers.aiohttp_fetchers import AIOHttpFetcherBackend

        self._backend = AIOHttpFetcherBackend()
        self._fetchers = None

    def get_fetchers(self):
        if self._fetchers is None:
            self._fetchers = self._backend.get_fetchers()
        return self._fetchers

    async def close(self):
        await self._backend.close()


_fetching = threading.local()  # .backend: the inspect() call's shared fetchers


def _fetch_args() -> dict:
    """ValidationContext arguments for fetching with the shared fetchers."""
    backend = getattr(_fetching, "backend", None)
    if backend is None:
        return {}
    return {"fetcher_backend": OwnedFetcherBackend(backend)}


def _timing_args(online: bool, past: _Past | None) -> dict:
    """ValidationContext arguments for validating now or in the past."""
    if past is None:
        return {"allow_fetching": online, "revocation_mode": "soft-fail",
                **(_fetch_args() if online else {})}
    # Revocation data is usually fetched just after signing. "Not revoked"
    # then also holds for the time of signing, hence retroactive_revinfo.
    return {"allow_fetching": False, "revocation_mode": "soft-fail", "moment": past.at,
            "ocsps": past.ocsps, "crls": past.crls, "retroactive_revinfo": True}


def _expired(status) -> bool:
    """Whether validation failed and a certificate in the chain (or the trust
    in its CA) has expired, so that validating as of an earlier time may help."""
    path = status.validation_path
    if (path is None or not (status.intact and status.valid) or status.trusted
            or status.revocation_details is not None):
        return False
    until = path.trust_anchor.trust_qualifiers.valid_until
    # The root itself isn't checked for expiry
    ends = [c.not_valid_after for c in path.iter_certs(include_root=False)]
    if until is not None:
        ends.append(until)
    return any(e < datetime.now(timezone.utc) for e in ends)


def _ts_context(registry, online: bool, past: _Past | None = None) -> ValidationContext:
    """Validation context for timestamp authorities: they are trusted when
    they are on the EU Trusted List or chain to a system root, whichever
    trust the signer's certificate came from. `_ts_trust_source` tells which."""
    return ValidationContext(trust_manager=_combined_trust(registry),
                             other_certs=system_roots() + (past.certs if past else []),
                             **_timing_args(online, past))


def _ts_trust_source(registry, path) -> tuple[bool, str]:
    """(on the EU Trusted List, readable source) for a trusted timestamp path."""
    if registry is not None and path is not None:
        from pyhanko.sign.validation.qualified.tsp import TSPTrustManager
        try:
            if TSPTrustManager(registry).as_trust_anchor(path.trust_anchor.authority):
                return True, "EU Trusted List"
        except Exception as e:
            log.info("TSA trusted list lookup failed: %r", e)
        return False, "system root store; not on the EU Trusted List"
    return False, "system root store"


def _contexts(registry, online: bool, past: _Past | None = None,
              ts_past: _Past | None = None):
    """Yield candidate (label, signer_vc, ts_vc, uses_tl) setups, in order of preference."""
    certs = past.certs if past else []
    if registry is not None:
        from pyhanko.sign.validation.qualified.tsp import TSPTrustManager
        vc = ValidationContext(trust_manager=TSPTrustManager(registry), other_certs=certs,
                               **_timing_args(online, past))
        yield "EU Trusted List", vc, _ts_context(registry, online, ts_past), True
    vc = ValidationContext(trust_roots=system_roots(), other_certs=certs,
                           **_timing_args(online, past))
    yield "system root store", vc, _ts_context(registry, online, ts_past), False


_FORMATS = {
    "/ETSI.CAdES.detached": "PAdES (CAdES)",
    "/adbe.pkcs7.detached": "PKCS#7 (older format)",
    "/adbe.pkcs7.sha1": "PKCS#7 with SHA-1 (obsolete format)",
    "/adbe.x509.rsa_sha1": "PKCS#1 with SHA-1 (obsolete format)",
    "/ETSI.RFC3161": "RFC 3161 timestamp",
}


def _format_text(sig_object) -> str:
    sub = str(sig_object.get("/SubFilter", "") or "")
    if not sub:
        return "Not stated in the document"
    return f"{_FORMATS.get(sub, 'Unknown format')}, {sub.lstrip('/')}"


def _hash_name(name: str) -> str:
    name = name.upper()
    if name.startswith("SHAKE"):  # "shake256_len": with an output length
        return name.removesuffix("_LEN")
    if name.startswith("SHA3_"):
        return name.replace("_", "-")
    return re.sub(r"^SHA(?=\d)", "SHA-", name).replace("_", "/")


def _algorithm_text(signer_info, cert: x509.Certificate | None) -> str:
    """Key type, padding scheme and hash, as the CMS signer info states them,
    with the key size or curve from the signer's certificate."""
    size = keyinfo.key_size(cert) if cert else ""
    size = f" {size}" if size else ""
    alg = signer_info["signature_algorithm"]
    digest = _hash_name(signer_info["digest_algorithm"]["algorithm"].native)
    try:
        kind = alg.signature_algo
    except ValueError:  # not known to asn1crypto
        return f"{alg['algorithm'].native}, {digest}"
    if kind == "rsassa_pkcs1v15":
        return f"RSA{size}, PKCS#1 v1.5 padding, {digest}"
    if kind == "rsassa_pss":
        params = alg["parameters"]
        pss_hash = _hash_name(params["hash_algorithm"]["algorithm"].native)
        text = f"RSA{size}, PSS padding, {pss_hash}"
        mgf = _hash_name(params["mask_gen_algorithm"]["parameters"]["algorithm"].native)
        return f"{text} (MGF1 with {mgf}, {params['salt_length'].native}-byte salt)"
    if kind in ("ed25519", "ed448"):  # no key size: the curve is in the name
        return f"{kind.capitalize()}, {digest}"
    return f"{kind.upper()}{size}, {digest}"  # ECDSA and DSA have no padding


def _token_signer_cert(signed_data) -> x509.Certificate | None:
    """The certificate in a CMS SignedData that its first signer names."""
    sid = signed_data["signer_infos"][0]["sid"]
    for choice in signed_data["certificates"] or []:
        cert = choice.chosen
        if not isinstance(cert, x509.Certificate):
            continue
        if sid.name == "issuer_and_serial_number":
            if (cert.issuer == sid.chosen["issuer"]
                    and cert.serial_number == sid.chosen["serial_number"].native):
                return cert
        elif cert.key_identifier == sid.chosen.native:
            return cert
    return None


def _imprint_hash(signed_data) -> str:
    """The hash of the timestamped data, from a timestamp token's TSTInfo."""
    tst_info = signed_data["encap_content_info"]["content"].parsed
    return _hash_name(tst_info["message_imprint"]["hash_algorithm"]["algorithm"].native)


def _signature_timestamp_algorithm(signer_info) -> str:
    """For the timestamp on a signature: the hash of the signature value it
    covers and the authority's signature algorithm. Empty if there is none."""
    for attr in signer_info["unsigned_attrs"] or []:
        if attr["type"].native != "signature_time_stamp_token":
            continue
        signed_data = attr["values"][0]["content"]
        signed_by = _algorithm_text(signed_data["signer_infos"][0],
                                    _token_signer_cert(signed_data))
        return f"{_imprint_hash(signed_data)} hash of the signature, signed with {signed_by}"
    return ""


def _best_status(sig, registry, online: bool, past: _Past | None = None,
                 ts_past: _Past | None = None):
    """Validate against each trust source in turn and return (status, signer_vc,
    ts_vc, label, uses_tl) of the one that says most."""
    best = None
    for label, svc, tsvc, uses_tl in _contexts(registry, online, past, ts_past):
        status = validate_pdf_signature(sig, signer_validation_context=svc,
                                        ts_validation_context=tsvc, key_usage_settings=_KU)
        # A revocation is final: another trust source that doesn't know the
        # issuer must not turn it into "identity not verified".
        final = (status.trusted or status.revocation_details is not None
                 or not status.intact or not status.valid)
        # Otherwise a source that knows the issuer (it built a path) says more
        # about the problem than one that doesn't.
        if final or best is None or (best[0].validation_path is None
                                     and status.validation_path is not None):
            best = status, svc, tsvc, label, uses_tl
        if final:
            break
    return best


def _claimed_time(sig, status) -> datetime | None:
    """The signing time according to the signer's computer."""
    when = status.signer_reported_dt or sig.self_reported_timestamp
    if when is not None and when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when


def _claimed_status(sig, best, registry, online: bool, archive: _Archive,
                    ts_past: _Past | None):
    """For an expired certificate when no trusted timestamp proves the signing
    time: like `best`, but as of the time the signer claims, or None if the
    chain wasn't trusted then either. The signer can claim any time, so this
    may only be used to say what the signature would be if it were true, or
    that the certificate had been revoked."""
    when = _claimed_time(sig, best[0])
    if when is None:
        return None
    for past in _Past.make(when, best[0], archive, best[1]).attempts():
        retry = _best_status(sig, registry, online, past, ts_past)
        if _settled(retry[0]):
            return retry
    return None


def _validate_signature(sig, info: SignatureInfo, registry, online: bool,
                        archive: _Archive, later: datetime | None):
    """`later` is the time of a trusted document timestamp that covers this
    signature, if there is one: the signature existed by then."""
    best = _best_status(sig, registry, online)
    ts_past = None
    tsv = best[0].timestamp_validity
    if later is not None and tsv is not None and _expired(tsv):
        for ts_past in _Past.make(later, tsv, archive, best[2]).attempts():
            best = _best_status(sig, registry, online, ts_past=ts_past)
            tsv = best[0].timestamp_validity
            if _settled(tsv):
                break
    at = None  # when the certificate was validated, if not now
    claimed = None  # like best, as of the time the signer claims (never proves anything)
    if _expired(best[0]):
        proven = (tsv.timestamp if tsv is not None and tsv.valid and tsv.intact and tsv.trusted
                  else later)
        if proven is not None:
            for past in _Past.make(proven, best[0], archive, best[1]).attempts():
                retry = _best_status(sig, registry, online, past, ts_past)
                # If none helps, the certificate had already expired by then
                if _settled(retry[0]):
                    best, at = retry, proven
                    break
        else:
            claimed = _claimed_status(sig, best, registry, online, archive, ts_past)
            if claimed is not None and claimed[0].revocation_details is not None:
                best, claimed = claimed, None
    status, vc, _, label, uses_tl = best

    tsv = status.timestamp_validity
    # Anyone can make a timestamp with any date, so its time only counts if the
    # timestamp is intact and its authority trusted.
    trusted_time = None
    ts_problem = ""  # for the headline
    info.signing_time = status.signer_reported_dt or sig.self_reported_timestamp
    info.time_source = "signer's computer clock"
    if tsv is not None:
        txt = f"Timestamped by {_name(tsv.signing_cert.subject)}"
        if not (tsv.valid and tsv.intact):
            ts_problem = "timestamp is invalid"
            txt += " (timestamp is INVALID, so its time is not used)"
        elif not tsv.trusted:
            ts_problem = "timestamp not trusted"
            txt += (f" with the time {tsv.timestamp:%Y-%m-%d %H:%M %Z} "
                    "(timestamp authority not trusted, so this time is not used)")
        else:
            trusted_time = info.signing_time = tsv.timestamp
            info.time_source = "trusted timestamp"
            on_tl, source = _ts_trust_source(registry, tsv.validation_path)
            qualified = False
            if on_tl:
                try:
                    qualified = _timestamp_qualified(registry, tsv)
                except Exception as e:
                    log.info("TSA qualification failed: %r", e)
            txt += (" (qualified timestamp)" if qualified
                    else f" (timestamp authority trusted: {source})")
        info.timestamp = txt + "."
    else:
        info.timestamp = "No trusted timestamp; the time comes from the signer's computer."

    # info.qes stays None (unknown) if the trusted list gave no answer: only
    # claim "not QES" when it did, or when the certificate is revoked
    if uses_tl and status.trusted and status.validation_path is not None:
        try:
            from pyhanko.sign.validation.qualified.assess import QualificationAssessor
            # Without a trusted time, assess the status now (None): the time the
            # signer claims could be backdated to before a CA lost its status.
            q = QualificationAssessor(registry).check_entity_cert_qualified(
                status.validation_path, moment=trusted_time or at)
            info.qes, info.qualification = _qualification_text(q)
        except Exception as e:
            log.info("qualification assessment failed: %r", e)
            info.qualification = f"Could not be assessed: {e}"
    elif claimed is not None and claimed[4]:
        when = _claimed_time(sig, status)
        try:
            from pyhanko.sign.validation.qualified.assess import QualificationAssessor
            q = QualificationAssessor(registry).check_entity_cert_qualified(
                claimed[0].validation_path, moment=when)
            info.qes_unproven, text = _qualification_text(q)
            if not info.qes_unproven:
                info.qes = False
            info.qualification = (f"{text} This is the status on {when:%Y-%m-%d}, the signing "
                                  "date according to the signer's computer. No trusted "
                                  "timestamp proves that date.")
        except Exception as e:
            log.info("qualification assessment failed: %r", e)
            info.qualification = f"Could not be assessed: {e}"
    elif status.revocation_details is not None:
        info.qes = False
        info.qualification = "Not assessed: the signer's certificate has been revoked."
    elif uses_tl and status.validation_path is not None:
        info.qualification = "Not assessed: the signer's certificate couldn't be validated."
    elif online and registry is not None:
        info.qes = False
        info.qualification = "Not qualified: the issuer is not on the EU Trusted List."

    _fill_verdict(info, status, vc, label, online, ts_problem, at)


def _fill_verdict(info, status, vc, source, online, ts_problem="", at=None):
    if not status.intact:
        info.verdict, info.headline = ERROR, "Signature is INVALID"
        info.integrity = "The signed content was altered: the document's hash doesn't match."
        info.changes = "The signed content has been tampered with."
        info.modified = True
        return
    if not status.valid:
        info.verdict, info.headline = ERROR, "Signature is INVALID"
        info.integrity = "The cryptographic signature doesn't verify against the certificate."
        return
    info.integrity = "The signature is cryptographically valid and the signed content is intact."
    ch_v, info.changes = _changes_text(status)
    tr_v, info.trust = _trust_text(status, source, online, at)
    rv_v, info.revocation = _revocation_text(status, vc, online, at)

    if rv_v == ERROR:
        info.verdict, info.headline = ERROR, "Signer's certificate is revoked"
        return
    if ch_v == ERROR:
        info.verdict, info.headline = ERROR, "Document was modified after signing"
        info.modified = True
        return
    ts_v = WARNING if ts_problem else OK
    worst = max((ch_v, tr_v, rv_v, ts_v), key=_RANK.index)
    info.verdict = worst
    if worst == OK:
        info.headline = ("Qualified electronic signature is valid" if info.qes
                         else "Signature is valid")
    elif info.qes_unproven:
        info.headline = "QES, but certificate expired and signing date not proven"
    elif tr_v != OK:
        info.headline = "Signature is valid, signer identity not verified"
    elif ch_v == WARNING:
        info.headline = "Signature is valid, document annotated after signing"
    elif rv_v != OK:
        info.headline = "Signature is valid, revocation status unknown"
    elif ts_problem:
        info.headline = f"Signature is valid, {ts_problem}"
    else:
        info.headline = "Signature is valid, with warnings"


def _doc_timestamp_statuses(sigs, registry, online: bool, archive: _Archive):
    """Validate the document timestamps, newest first: each one that is
    trusted proves that everything it covers existed at its time, so an older
    one whose certificate has expired since can be validated as of then.
    Returns ({index: status or exception}, {index: time by which a trusted
    later timestamp proves signature `index` existed})."""
    statuses, later = {}, {}
    proven = None  # (revision, time) of the oldest trusted timestamp so far
    for i in range(len(sigs) - 1, -1, -1):
        sig = sigs[i]
        if proven is not None and sig.signed_revision < proven[0]:
            later[i] = proven[1]
        if sig.sig_object_type != "/DocTimeStamp":
            continue
        try:
            vc = _ts_context(registry, online)
            status = validate_pdf_timestamp(sig, validation_context=vc)
            if i in later and _expired(status):
                for past in _Past.make(later[i], status, archive, vc).attempts():
                    status = validate_pdf_timestamp(
                        sig, validation_context=_ts_context(registry, online, past))
                    if _settled(status):
                        break
        except Exception as e:
            statuses[i] = e
            continue
        statuses[i] = status
        if (status.intact and status.valid and status.trusted and status.coverage in
                (SignatureCoverageLevel.ENTIRE_FILE, SignatureCoverageLevel.ENTIRE_REVISION)):
            proven = sig.signed_revision, status.timestamp
    return statuses, later


def _fill_doc_timestamp(status, info: SignatureInfo, registry):
    info.signing_time = status.timestamp
    info.time_source = "document timestamp"
    if not (status.intact and status.valid):
        info.verdict, info.headline = ERROR, "Timestamp is INVALID"
        info.integrity = "The timestamp doesn't match the document."
        return
    info.integrity = "The timestamp is cryptographically valid and the content is intact."
    ch_v, info.changes = _changes_text(status)
    tr_v = OK if status.trusted else WARNING
    info.trust = (f"The timestamp authority is trusted "
                  f"({_ts_trust_source(registry, status.validation_path)[1]})." if status.trusted
                  else "The timestamp authority is not trusted.")
    info.verdict = max((ch_v, tr_v), key=_RANK.index)
    info.headline = "Document timestamp is valid" if info.verdict == OK else \
        "Document timestamp, with warnings"


def inspect(path: str, online: bool = False, data: bytes | None = None,
            password: str | None = None) -> InspectResult:
    """Validate the signatures in `data` (the document as shown to the user),
    or in the file at `path` if it isn't given. `password` opens an encrypted
    document."""
    _fetching.backend = _SharedFetcherBackend() if online else None
    try:
        return _inspect(path, online, data, password)
    finally:
        _fetching.backend = None


def _inspect(path: str, online: bool, data: bytes | None,
             password: str | None) -> InspectResult:
    if data is None:
        with open(path, "rb") as f:
            data = f.read()
    reader = encryption.open_reader(data, password)
    sigs = list(reader.embedded_signatures)
    locations = _widget_locations(data, password)

    registry, tl_note = None, ""
    no_eu_signer = False  # then no signature can be a QES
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
            no_eu_signer = True

    archive = _load_archive(reader)
    ts_statuses, later = _doc_timestamp_statuses(sigs, registry, online, archive)
    results = []
    for i, sig in enumerate(sigs):
        is_ts = sig.sig_object_type == "/DocTimeStamp"
        info = SignatureInfo(field_name=sig.field_name or "",
                             kind="timestamp" if is_ts else "signature")
        so = sig.sig_object
        info.reason = str(so.get("/Reason", "") or "")
        info.location = str(so.get("/Location", "") or "")
        info.contact = str(so.get("/ContactInfo", "") or "")
        _fill_ltv(sig, info, archive)
        if not is_ts:
            from pyhanko.sign.fields import MDPPerm
            level = _sig_docmdp(sig)
            info.locks = {
                MDPPerm.NO_CHANGES: "Locked: no further changes or signatures are allowed.",
                MDPPerm.FILL_FORMS: "Only filling in forms and adding signatures is allowed.",
                MDPPerm.ANNOTATE: "Only filling in forms, commenting and adding "
                                  "signatures is allowed.",
            }.get(level, "")
        info.format = _format_text(so)
        try:
            info.algorithm = _algorithm_text(sig.signer_info, sig.signer_cert)
        except Exception as e:
            log.info("cannot read the algorithm of %s: %r", info.field_name, e)
        try:
            # a document timestamp's own algorithm is in info.algorithm
            info.timestamp_algorithm = (
                f"{_imprint_hash(sig.signed_data)} hash of the document" if is_ts
                else _signature_timestamp_algorithm(sig.signer_info))
        except Exception as e:
            log.info("cannot read the timestamp algorithm of %s: %r", info.field_name, e)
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
                if isinstance(ts_statuses[i], Exception):
                    raise ts_statuses[i]
                _fill_doc_timestamp(ts_statuses[i], info, registry)
            else:
                _validate_signature(sig, info, registry, online, archive, later.get(i))
        except Exception as e:
            log.info("validation of %s failed: %r", info.field_name, e)
            info.verdict = ERROR
            info.headline = "The signature could not be validated"
            info.integrity = str(e) or type(e).__name__
        if no_eu_signer and info.kind == "signature" and info.qes is None:
            info.qes = False
        results.append(info)
    return InspectResult(results, online, tl_note)
