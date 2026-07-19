"""
Generates a SAMPLE, self-signed Offline e-KYC ZIP + matching test certificate
so the upload/verify/dashboard flow can be exercised end-to-end without a
real UIDAI document. This is for local testing only - it proves the
extraction -> signature-verification -> comparison pipeline works, not that
your production cert handling is correct.

Usage:
    python scripts/generate_test_ekyc.py --name "Ravi Kumar" --dob 1990-05-12 \
        --gender M --mobile 9876543210 --email ravi@example.com \
        --address "12 MG Road" --pin 560001 --share-code 1234

Outputs:
    test_data/sample_ekyc.zip          (upload this in the web form)
    app/certs/uidai_offline_publickey.cer   (test cert - overwrites any real one!)
"""
import argparse
import hashlib
import io
import os
import sys

import pyzipper
from lxml import etree
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import datetime as dt
from signxml import XMLSigner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def build_xml(args) -> bytes:
    reference_id = "1234567890123456789012"
    root = etree.Element("OfflineKycV2", referenceId=reference_id)
    from app.aadhaar_parser import _sha_generator, _aadhaar_last_digit
    n = _aadhaar_last_digit(reference_id)
    root.set("m", _sha_generator(args.mobile + args.share_code, n))
    root.set("e", _sha_generator(args.email + args.share_code, n))

    uid_data = etree.SubElement(root, "UidData")
    etree.SubElement(uid_data, "Poi", name=args.name, dob=args.dob, gender=args.gender, co="")
    etree.SubElement(
        uid_data, "Poa",
        house=args.address, street="", loc="", dist=args.district,
        state=args.state, pc=args.pin, country="India", po="",
    )
    pht = etree.SubElement(uid_data, "Pht")
    pht.text = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgICAgMCAgIDAwMDBAYEBAQEBAgGBgUGCQgKCgkICQkKDA8MCgsOCwkJDRENDg8QEBEQCgwSExIQEw8QEBD/2wBDAQMDAwQDBAgEBAgQCwkLEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBD/wAARCAAKAAoDASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAj/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/8QAFQEBAQAAAAAAAAAAAAAAAAAAAAX/xAAUEQEAAAAAAAAAAAAAAAAAAAAA/9oADAMBAAIRAxEAPwCdABmX/9k="

    return root  # signed separately below, in main()


def make_keypair_and_cert():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TEST ONLY - Not UIDAI"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Local Test Certificate"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.utcnow())
        .not_valid_after(dt.datetime.utcnow() + dt.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return key, cert


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--name", default="Ravi Kumar")
    p.add_argument("--dob", default="1990-05-12")
    p.add_argument("--gender", default="M")
    p.add_argument("--mobile", default="9876543210")
    p.add_argument("--email", default="ravi@example.com")
    p.add_argument("--address", default="12 MG Road")
    p.add_argument("--district", default="Bengaluru Urban")
    p.add_argument("--state", default="Karnataka")
    p.add_argument("--pin", default="560001")
    p.add_argument("--share-code", default="1234")
    args = p.parse_args()

    root_el = build_xml(args)

    key, cert = make_keypair_and_cert()
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    signer = XMLSigner(signature_algorithm="rsa-sha256", digest_algorithm="sha256")
    signed_root = signer.sign(root_el, key=key_pem, cert=cert_pem)
    xml_bytes = etree.tostring(signed_root, xml_declaration=True, encoding="UTF-8")

    out_dir = os.path.join(ROOT, "test_data")
    os.makedirs(out_dir, exist_ok=True)
    zip_path = os.path.join(out_dir, "sample_ekyc.zip")

    with pyzipper.AESZipFile(
        zip_path, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
    ) as zf:
        zf.setpassword(args.share_code.encode())
        zf.writestr("sample.xml", xml_bytes)

    cert_dir = os.path.join(ROOT, "app", "certs")
    os.makedirs(cert_dir, exist_ok=True)
    with open(os.path.join(cert_dir, "uidai_offline_publickey.cer"), "wb") as f:
        f.write(cert_pem)

    print(f"Wrote {zip_path}")
    print(f"Share code: {args.share_code}")
    print(f"Wrote TEST cert to {cert_dir}/uidai_offline_publickey.cer (overwrote any existing cert)")
    print("\nRegister a seller with matching details, then upload this ZIP to see a high match score.")


if __name__ == "__main__":
    main()
