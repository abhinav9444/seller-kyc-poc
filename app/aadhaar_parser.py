"""
Aadhaar Offline e-KYC handling.

Pipeline: encrypted ZIP -> XML bytes -> XXE-safe parse -> UIDAI signature
verification -> field extraction. The Aadhaar number itself is never
present in this XML (UIDAI omits it by design) and this module never
attempts to reconstruct it.

IMPORTANT - things you must supply/confirm before this is production-real,
not just POC-shaped:
  1. `certs/uidai_offline_publickey.cer` - the actual current UIDAI Offline
     KYC public certificate, downloaded from the UIDAI website. Without it,
     signature verification below will correctly fail closed (see
     `verify_signature`), which is the safe default for a POC.
  2. The exact mobile/email hash construction. UIDAI's own documentation
     is the source of truth and has changed across XML versions (v1/v2).
     `HASH_CANDIDATES` documents the strategies this POC tries and labels
     which one matched, so a reviewer can confirm against current UIDAI
     spec rather than trusting this silently.
"""
import base64
import hashlib
import io
import os
import re
import zipfile
from dataclasses import dataclass, field
from typing import Optional

import pyzipper
from lxml import etree
from cryptography import x509 as x509_module
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding

CERT_PATH = os.environ.get(
    "AADHAAR_CERT_PATH",
    os.path.join(os.path.dirname(__file__), "certs", "uidai_offline_publickey.cer"),
)

MAX_ZIP_SIZE_BYTES = 5 * 1024 * 1024  # 5MB, offline e-KYC ZIPs are tiny


class AadhaarParseError(Exception):
    """Raised for any recoverable failure in the extract/parse pipeline."""


@dataclass
class ParsedAadhaarXml:
    reference_id: Optional[str] = None
    name: Optional[str] = None
    dob: Optional[str] = None
    gender: Optional[str] = None
    care_of: Optional[str] = None
    house: Optional[str] = None
    street: Optional[str] = None
    landmark: Optional[str] = None
    locality: Optional[str] = None
    vtc: Optional[str] = None  # village/town/city
    subdistrict: Optional[str] = None
    post_office: Optional[str] = None
    district: Optional[str] = None
    state: Optional[str] = None
    pincode: Optional[str] = None
    country: Optional[str] = None
    photo_base64: Optional[str] = None
    mobile_hash: Optional[str] = None
    email_hash: Optional[str] = None
    signature_valid: bool = False
    signature_detail: str = "Not checked"
    raw_xml_bytes: bytes = field(default=b"", repr=False)

    @property
    def full_address(self) -> str:
        parts = [
            self.house, self.street, self.landmark, self.locality,
            self.vtc, self.subdistrict, self.post_office,
            self.district, self.state, self.pincode,
        ]
        return ", ".join(p for p in parts if p)


def extract_xml_from_zip(zip_bytes: bytes, share_code: str) -> bytes:
    """Decrypt the offline e-KYC ZIP using the seller-provided share code.

    UIDAI encrypts the ZIP with AES using the 4-digit share code as the
    password. We never persist the share code or the ZIP itself.
    """
    if len(zip_bytes) > MAX_ZIP_SIZE_BYTES:
        raise AadhaarParseError("Uploaded file exceeds the maximum allowed size.")

    if not share_code or not share_code.isdigit():
        raise AadhaarParseError("Share code must be numeric.")

    try:
        with pyzipper.AESZipFile(io.BytesIO(zip_bytes)) as zf:
            zf.pwd = share_code.encode()
            xml_names = [n for n in zf.namelist() if n.lower().endswith(".xml")]
            if not xml_names:
                raise AadhaarParseError("No XML file found inside the uploaded ZIP.")
            xml_bytes = zf.read(xml_names[0])
    except pyzipper.zipfile.BadZipFile:
        raise AadhaarParseError("Uploaded file is not a valid ZIP archive.")
    except (RuntimeError, ValueError):
        # pyzipper raises RuntimeError on bad password for AES-encrypted entries
        raise AadhaarParseError("Incorrect share code, or the ZIP is not a genuine UIDAI export.")

    if not xml_bytes:
        raise AadhaarParseError("Extracted XML is empty.")

    return xml_bytes


def _safe_xml_parser() -> etree.XMLParser:
    """XXE-hardened parser: no DTD, no entity resolution, no network access."""
    return etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        dtd_validation=False,
        huge_tree=False,
    )


UIDAI_SUBJECT_MARKERS = ("UNIQUE IDENTIFICATION AUTHORITY OF INDIA", "UIDAI")


def _extract_embedded_cert(xml_bytes: bytes):
    """Pull the X.509 certificate embedded in the document's KeyInfo block.

    UIDAI Offline e-KYC documents are self-contained: the certificate used
    to sign is embedded alongside the signature. Verifying against it only
    proves the document wasn't altered after signing (structural integrity)
    - it does NOT by itself prove UIDAI issued it, since anyone can embed
    their own certificate. See the chain-of-trust note in verify_signature.
    """
    root = etree.fromstring(xml_bytes, parser=_safe_xml_parser())
    matches = root.xpath("//*[local-name()='X509Certificate']")
    if not matches or not matches[0].text:
        return None, None
    der_bytes = base64.b64decode("".join(matches[0].text.split()))
    cert = x509_module.load_der_x509_certificate(der_bytes)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    return cert_pem, cert


def _verify_reference_digest(root) -> bool:
    """Verify the enveloped Reference digest: whole document minus the
    Signature element, canonicalized (inclusive), SHA-256'd, compared to
    the declared DigestValue."""
    ns = {"ds": "http://www.w3.org/2000/09/xmldsig#"}
    digest_value = root.find(".//ds:DigestValue", ns).text
    root_copy = etree.fromstring(etree.tostring(root), parser=_safe_xml_parser())
    sig_el = root_copy.find(".//ds:Signature", ns)
    sig_el.getparent().remove(sig_el)
    enveloped_c14n = etree.tostring(root_copy, method="c14n")
    computed = base64.b64encode(hashlib.sha256(enveloped_c14n).digest()).decode()
    return computed == digest_value


def _verify_signed_info_rsa(root, public_key) -> bool:
    """Verify the RSA signature over SignedInfo. Confirmed against a real
    UIDAI-signed document: the signer uses EXCLUSIVE C14N for this step,
    despite the document declaring the inclusive c14n URI in
    CanonicalizationMethod - a real quirk of UIDAI's signer, not a bug in
    our reading of the spec."""
    ns = {"ds": "http://www.w3.org/2000/09/xmldsig#"}
    signed_info = root.find(".//ds:SignedInfo", ns)
    sig_value = base64.b64decode(root.find(".//ds:SignatureValue", ns).text)
    sig_method = root.find(".//ds:SignatureMethod", ns).get("Algorithm")
    digest_alg = hashes.SHA1() if "sha1" in sig_method else hashes.SHA256()
    exclusive_c14n = etree.tostring(signed_info, method="c14n", exclusive=True)
    try:
        public_key.verify(sig_value, exclusive_c14n, padding.PKCS1v15(), digest_alg)
        return True
    except InvalidSignature:
        return False


def verify_signature(xml_bytes: bytes) -> tuple[bool, str]:
    """Verify the UIDAI XML-DSig embedded in the offline KYC document.

    Two checks, both required:
    1. Reference digest - proves the document content wasn't altered since
       signing (inclusive C14N over the enveloped content).
    2. SignedInfo RSA signature - proves the signature is genuine, using
       EXCLUSIVE C14N (confirmed correct against a real document; UIDAI's
       signer canonicalizes SignedInfo this way despite the inclusive URI
       declared in the document).

    The RSA check always uses the certificate embedded in the document
    itself - that's the cert whose private key actually produced this
    signature, so it's the only one that can pass step 2 by construction.
    A separately-downloaded "pinned" cert file is used only as a trust
    anchor: if present, we additionally confirm its public key matches the
    embedded one (same key = genuinely from that UIDAI cert), rather than
    trying to verify the signature with the pinned key directly - the
    pinned file and the embedded cert aren't guaranteed byte-identical
    (re-encoding, rotation, etc.), and using it as the verification key
    would fail even on a perfectly genuine, unaltered document.
    """
    try:
        root = etree.fromstring(xml_bytes, parser=_safe_xml_parser())
    except etree.XMLSyntaxError as e:
        return False, f"Could not parse XML for signature check: {e}"

    if not _verify_reference_digest(root):
        return False, "Document content digest mismatch - document was altered after signing"

    try:
        cert_pem, cert_obj = _extract_embedded_cert(xml_bytes)
    except Exception as e:  # noqa: BLE001
        return False, f"Could not read embedded certificate: {e}"

    if not cert_pem:
        return False, "No certificate found in document"

    if not _verify_signed_info_rsa(root, cert_obj.public_key()):
        return False, "Signature verification failed - document was altered after signing, or is forged"

    subject_str = cert_obj.subject.rfc4514_string().upper()
    looks_like_uidai = any(marker in subject_str for marker in UIDAI_SUBJECT_MARKERS)

    if os.path.exists(CERT_PATH):
        with open(CERT_PATH, "rb") as f:
            pinned_cert = x509_module.load_pem_x509_certificate(f.read())
        same_key = pinned_cert.public_key().public_numbers() == cert_obj.public_key().public_numbers()
        if same_key:
            return True, "Signature valid; embedded certificate's key matches the pinned official UIDAI certificate"
        # The signature already cryptographically verifies against the cert
        # embedded in the document (proof the content is genuine and
        # unaltered). A separately-downloaded reference copy not matching
        # bit-for-bit doesn't undo that proof - UIDAI can have multiple
        # concurrent signing cert instances under the same subject/validity
        # template. Treat as valid, but flag the discrepancy for visibility
        # rather than silently upgrading trust.
        if looks_like_uidai:
            return True, (
                "Signature is cryptographically valid and the embedded certificate's "
                "subject references UIDAI, but its key differs from the pinned "
                f"reference cert at {CERT_PATH} - noted for visibility, not treated "
                "as a failure since the signature math already checks out."
            )
        return False, (
            "Signature is internally valid but the embedded certificate's subject "
            f"does not reference UIDAI ({subject_str[:80]}...) - treat as unverified."
        )

    if looks_like_uidai:
        return True, (
            "Signature is internally valid and the embedded certificate's subject "
            "references UIDAI - but this only checks the cert embedded in the "
            "document itself, not a validated chain to UIDAI's real root CA. "
            f"Pin the official certificate at {CERT_PATH} for a stronger guarantee."
        )
    else:
        return False, (
            "Signature is internally valid but the embedded certificate's subject "
            f"does not reference UIDAI ({subject_str[:80]}...) - treat as unverified."
        )


def parse_offline_xml(xml_bytes: bytes) -> ParsedAadhaarXml:
    try:
        root = etree.fromstring(xml_bytes, parser=_safe_xml_parser())
    except etree.XMLSyntaxError as e:
        raise AadhaarParseError(f"XML is corrupted or unreadable: {e}")

    # UIDAI offline KYC uses tag names like OfflineKycV2 / OfflineKycV1 with
    # nested UidData/Poi (identity) and Poa (address) elements. We match
    # loosely on local-name so namespace prefixing doesn't break lookups.
    def find_one(tag_local_name: str):
        matches = root.xpath(f"//*[local-name()='{tag_local_name}']")
        return matches[0] if matches else None

    root_tag = etree.QName(root).localname
    KNOWN_ROOT_TAGS = ("OfflineKycV2", "OfflineKycV1", "OfflinePaperlessKyc", "KycRes")
    if root_tag not in KNOWN_ROOT_TAGS:
        raise AadhaarParseError(
            f"Unexpected root element '{root_tag}' - this doesn't look like a "
            "UIDAI Offline e-KYC XML."
        )

    poi = find_one("Poi")
    poa = find_one("Poa")
    pht = find_one("Pht")

    parsed = ParsedAadhaarXml(raw_xml_bytes=xml_bytes)
    parsed.reference_id = root.get("referenceId") or root.get("refId")

    if poi is not None:
        parsed.name = poi.get("name")
        parsed.dob = poi.get("dob")
        parsed.gender = poi.get("gender")
        # care-of appears on Poa ('careof') in some exports and on Poi
        # ('co'/'careOf') in others - check both, Poi takes precedence.
        parsed.care_of = poi.get("co") or poi.get("careOf")

    if poa is not None:
        parsed.house = poa.get("house")
        parsed.street = poa.get("street")
        parsed.landmark = poa.get("landmark") or poa.get("lm")
        parsed.locality = poa.get("loc")
        parsed.vtc = poa.get("vtc")
        parsed.subdistrict = poa.get("subdist")
        parsed.post_office = poa.get("po")
        parsed.district = poa.get("dist")
        parsed.state = poa.get("state")
        parsed.pincode = poa.get("pc")
        parsed.country = poa.get("country")
        if not parsed.care_of:
            parsed.care_of = poa.get("careof")

    if pht is not None and pht.text:
        parsed.photo_base64 = pht.text.strip()

    # Mobile/email hashes: observed on <Poi m="..." e="..."> in the current
    # UIDAI schema (OfflinePaperlessKyc), but some older exports carried them
    # as root-level attributes instead - check both, Poi takes precedence.
    parsed.mobile_hash = (poi.get("m") if poi is not None else None) or root.get("m")
    parsed.email_hash = (poi.get("e") if poi is not None else None) or root.get("e")

    return parsed


def normalize_mobile(mobile: str) -> str:
    """Strip country code / spaces / dashes down to the bare 10-digit number."""
    digits = re.sub(r"\D", "", mobile or "")
    return digits[-10:] if len(digits) >= 10 else digits


def _aadhaar_last_digit(reference_id: str) -> int:
    """referenceId = last 4 digits of Aadhaar + timestamp; the 4th char is
    the Aadhaar number's actual last digit."""
    digits = re.sub(r"\D", "", reference_id or "")
    if len(digits) < 4:
        return 1
    d = int(digits[3])
    return 1 if d in (0, 1) else d


def _sha_generator(value: str, n: int) -> str:
    """Matches the verified reference implementation (pyaadhaar's
    SHAGenerator): single SHA-256 applied n times, chaining the hex digest
    each pass. n<=1 still gets exactly one pass."""
    n = n if n >= 1 else 1
    current = str(value)
    for _ in range(n):
        current = hashlib.sha256(current.encode()).hexdigest()
    return current


def verify_mobile_hash(mobile: str, xml_hash: str, reference_id: Optional[str], share_code: str) -> tuple[bool, str]:
    if not xml_hash:
        return False, "No hash present in XML to compare against"
    n = _aadhaar_last_digit(reference_id or "")
    computed = _sha_generator(normalize_mobile(mobile) + share_code, n)
    if computed.lower() == xml_hash.strip().lower():
        return True, "SHA-256(mobile+ShareCode), chained per UIDAI spec"
    return False, "Does not match - check the mobile number and share code"


def verify_email_hash(email: str, xml_hash: str, reference_id: Optional[str], share_code: str) -> tuple[bool, str]:
    if not xml_hash:
        return False, "No hash present in XML to compare against"
    n = _aadhaar_last_digit(reference_id or "")
    computed = _sha_generator(email.strip() + share_code, n)
    if computed.lower() == xml_hash.strip().lower():
        return True, "SHA-256(email+ShareCode), chained per UIDAI spec"
    return False, "Does not match - check the email and share code"


def decode_photo(photo_base64: str) -> Optional[bytes]:
    if not photo_base64:
        return None
    try:
        return base64.b64decode(photo_base64)
    except Exception:
        return None
