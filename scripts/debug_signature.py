"""
Diagnoses exactly where signature verification fails, without printing any
personal data - only technical pass/fail info safe to share for debugging.

Usage:
    python scripts/debug_signature.py path/to/offlineaadhaar.zip <share_code>
"""
import sys
import base64
import hashlib
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lxml import etree
from app.aadhaar_parser import extract_xml_from_zip, _extract_embedded_cert, _safe_xml_parser


def main():
    if len(sys.argv) != 3:
        print("Usage: python scripts/debug_signature.py path/to/file.zip SHARE_CODE")
        sys.exit(1)

    zip_path, share_code = sys.argv[1], sys.argv[2]
    with open(zip_path, "rb") as f:
        zip_bytes = f.read()

    xml_bytes = extract_xml_from_zip(zip_bytes, share_code)
    print(f"[1] Extracted XML: {len(xml_bytes)} bytes, sha256={hashlib.sha256(xml_bytes).hexdigest()[:16]}...")

    root = etree.fromstring(xml_bytes, parser=_safe_xml_parser())
    print(f"[2] Root element: {etree.QName(root).localname}")

    ns = {"ds": "http://www.w3.org/2000/09/xmldsig#"}
    ref = root.find(".//ds:Reference", ns)
    digest_value = root.find(".//ds:DigestValue", ns).text
    transforms = [t.get("Algorithm") for t in root.findall(".//ds:Transform", ns)]
    print(f"[3] Reference URI={ref.get('URI')!r}, Transforms={transforms}")

    # Recompute the Reference digest: enveloped-signature transform = whole
    # doc minus the Signature element, then c14n, then digest.
    root_copy = etree.fromstring(xml_bytes, parser=_safe_xml_parser())
    sig_el = root_copy.find(".//ds:Signature", ns)
    sig_el.getparent().remove(sig_el)
    enveloped_c14n = etree.tostring(root_copy, method="c14n")
    computed_digest = base64.b64encode(hashlib.sha256(enveloped_c14n).digest()).decode()
    print(f"[4] Reference digest matches: {computed_digest == digest_value} "
          f"(computed={computed_digest[:20]}..., xml={digest_value[:20]}...)")

    signed_info = root.find(".//ds:SignedInfo", ns)
    sig_value = base64.b64decode(root.find(".//ds:SignatureValue", ns).text)
    signed_info_c14n = etree.tostring(signed_info, method="c14n")
    print(f"[5] SignedInfo c14n: {len(signed_info_c14n)} bytes, "
          f"sha256={hashlib.sha256(signed_info_c14n).hexdigest()[:16]}...")

    cert_pem, cert_obj = _extract_embedded_cert(xml_bytes)
    print(f"[6] Embedded cert subject CN: "
          f"{cert_obj.subject.get_attributes_for_oid(__import__('cryptography.x509.oid', fromlist=['NameOID']).NameOID.COMMON_NAME)[0].value}")
    print(f"    Valid: {cert_obj.not_valid_before_utc} to {cert_obj.not_valid_after_utc}")

    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes
    sig_method = root.find(".//ds:SignatureMethod", ns).get("Algorithm")
    print(f"[7] SignatureMethod: {sig_method}")
    digest_alg = hashes.SHA1() if "sha1" in sig_method else hashes.SHA256()
    try:
        cert_obj.public_key().verify(sig_value, signed_info_c14n, padding.PKCS1v15(), digest_alg)
        print("[8] RSA signature verify: PASS")
    except Exception:
        print("[8] RSA signature verify: FAIL (standard inclusive C14N + declared digest)")
        print("    Trying alternate canonicalization/digest combinations...")
        variants = []
        # Exclusive C14N (in case the URI is mislabeled)
        variants.append(("exclusive c14n, SHA1", etree.tostring(signed_info, method="c14n", exclusive=True), hashes.SHA1()))
        variants.append(("exclusive c14n, SHA256", etree.tostring(signed_info, method="c14n", exclusive=True), hashes.SHA256()))
        # Inclusive c14n with comments
        variants.append(("inclusive c14n w/ comments, SHA1", etree.tostring(signed_info, method="c14n", with_comments=True), hashes.SHA1()))
        # Declared digest swapped (SHA256 despite rsa-sha1 label, or vice versa)
        other_alg = hashes.SHA256() if isinstance(digest_alg, hashes.SHA1) else hashes.SHA1()
        variants.append(("inclusive c14n (as [5]), other digest", signed_info_c14n, other_alg))

        found = False
        for label, c14n_bytes, alg in variants:
            try:
                cert_obj.public_key().verify(sig_value, c14n_bytes, padding.PKCS1v15(), alg)
                print(f"[9] MATCH FOUND: {label}")
                found = True
                break
            except Exception:
                continue
        if not found:
            print("[9] No variant matched. This needs a byte-level diff against a")
            print("    known-good verifier (e.g. the Java tool UIDAI references) to")
            print("    resolve further - not something guessable from outside.")


if __name__ == "__main__":
    main()
