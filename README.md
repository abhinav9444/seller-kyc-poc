# Seller Verification POC — Aadhaar Offline e-KYC

> A proof-of-concept FastAPI application for verifying marketplace/seller identities using UIDAI's **Aadhaar Offline e-KYC** — without ever storing or displaying an Aadhaar number.

Sellers register basic details, upload the Offline e-KYC ZIP they download from UIDAI, and get a verification dashboard that cross-checks their registration against the signed XML: name, DOB, gender, address, PIN, mobile, and email — plus a cryptographic check of UIDAI's digital signature.

---

## Why Offline e-KYC

UIDAI's Offline e-KYC XML is purpose-built for exactly this: it's digitally signed by UIDAI, contains demographic data and a photo, and **deliberately omits the Aadhaar number itself**, so it's safe for a third party to receive and process. This app never asks for, stores, or displays an Aadhaar number anywhere.

---

## Features

| Capability | Details |
|---|---|
| **Signature verification** | Validates UIDAI's XML-DSig signature (RSA + exclusive C14N over `SignedInfo`, confirmed against real signed documents) against the officially pinned UIDAI certificate |
| **Field comparison** | Name, DOB, gender, address, and PIN — with fuzzy/token-based matching and DOB format normalization (handles `DD-MM-YYYY` vs `YYYY-MM-DD`) |
| **Contact verification** | Mobile and email verified via UIDAI's documented hash algorithm — `SHA-256(value + ShareCode)`, chained N times (N = last digit of Aadhaar, recovered from the document's reference ID) |
| **Strict "Verified" gate** | All seven checks (name, DOB, gender, address, PIN, mobile, email) plus a valid signature must pass — one failing field caps the result at "Needs Review," never a false "Verified" |
| **Privacy by design** | Share codes, uploaded ZIPs, and extracted XML are held in memory only for the request and dereferenced immediately after use — never written to disk or the database |
| **Encryption at rest** | Seller PII (name, DOB, gender, address, phone, email) is field-level encrypted with Fernet |

---

## Quick start

```bash
git clone <your-repo-url>
cd seller-kyc-poc
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open **http://127.0.0.1:8000** and follow the flow:

1. **Register** — name, DOB, gender, address, PIN
2. **Upload** — Offline e-KYC ZIP + share code + mobile + email (asked once, here)
3. **Dashboard** — full comparison, contact verification, and signature status

### Try it without a real Aadhaar document

```bash
python scripts/generate_test_ekyc.py \
  --name "Ravi Kumar" --dob 1990-05-12 --gender M \
  --mobile 9876543210 --email ravi@example.com \
  --address "12 MG Road" --pin 560001 --share-code 1234
```

This generates a self-signed sample ZIP at `test_data/sample_ekyc.zip` and a matching test certificate. Register a seller with the same details, upload the sample ZIP with share code `1234`, and you'll see a fully verified result.

---

## Project layout

```
app/
├── main.py              FastAPI routes: register → upload → dashboard
├── aadhaar_parser.py    ZIP decryption, XXE-safe XML parsing, signature + hash verification
├── verification.py      Field comparison engine and scoring/status logic
├── models.py            SQLAlchemy models (Seller, OfflineXmlRecord, VerificationResult)
├── crypto_utils.py       Field-level encryption at rest
├── database.py          SQLite engine/session
├── templates/           Jinja2 templates (registration, upload, dashboard)
├── static/style.css     Dashboard styling
└── certs/               UIDAI's official signing certificate goes here
scripts/
├── generate_test_ekyc.py   Builds a self-signed sample ZIP for local testing
└── debug_signature.py      Diagnoses signature verification issues, field by field
```

---

## Setting up the real UIDAI certificate

Download the current certificate from UIDAI and save it as `app/certs/uidai_offline_publickey.cer`:

- **Current cert:** https://uidai.gov.in/images/authDoc/uidai_offline_publickey_2026.cer
- **All dated certs:** https://uidai.gov.in/en/916-developer-section/data-and-downloads-section/19388-uidai-certificate-details-2.html

Signature verification always checks the certificate **embedded in the document** first (that's the one whose private key actually produced the signature). The pinned file is used as a secondary trust anchor — if its public key matches the embedded one, you get a stronger confidence message; if it doesn't match but the embedded cert still identifies UIDAI, the signature is still accepted (with a note), since the cryptographic proof already stands on its own.

---

## Verified algorithms

These were confirmed against a real signed document and a working reference implementation ([`pyaadhaar`](https://pypi.org/project/pyaadhaar/)), not just UIDAI's prose documentation:

- **Mobile/email hash:** `SHA-256(value + ShareCode)`, chained as single (not nested) SHA-256 passes, N times, where N is the last digit of the Aadhaar number (0 or 1 both count as 1 pass). N is recovered from the document's `referenceId` — no need to collect the Aadhaar number itself.
- **Signature:** `SignedInfo` is canonicalized with **exclusive** C14N for the RSA check, even though the document declares the inclusive C14N algorithm URI — a real quirk of UIDAI's signer, confirmed by testing against an actual document rather than assumed.

---

## Security notes

- Aadhaar numbers are never present in Offline e-KYC XML by UIDAI's own design, and this app never attempts to derive or store one.
- Share codes and uploaded ZIPs/XML live only in request memory, dereferenced immediately after use.
- XML parsing is XXE-hardened (no DTD loading, no entity resolution, no network access).
- Signature verification fails closed when the document can't be parsed or the digest doesn't match.

## Before production

- **Add authentication** — every route is currently open, by design, to keep the demo simple.
- **Swap SQLite for Postgres** (`app/database.py`).
- **Move the encryption key out of `secret.key`** (`app/crypto_utils.py`) and into a real secrets manager/KMS.
- **Validate the full certificate chain** to UIDAI's root CA, not just the leaf cert, for anything beyond a POC.

## License

Add your preferred license here (MIT, Apache-2.0, etc.) before publishing.
