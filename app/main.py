import datetime
import os
import shutil
import tempfile

from fastapi import FastAPI, Request, Form, UploadFile, File, Depends, HTTPException
from fastapi.responses import RedirectResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from . import models, verification
from .aadhaar_parser import (
    AadhaarParseError,
    extract_xml_from_zip,
    parse_offline_xml,
    verify_signature,
    verify_mobile_hash,
    verify_email_hash,
    normalize_mobile,
)
from .crypto_utils import encrypt, decrypt
from .database import Base, engine, get_db

Base.metadata.create_all(bind=engine)

BASE_DIR = os.path.dirname(__file__)
app = FastAPI(title="Seller Verification POC")
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))

PHOTO_DIR = os.path.join(BASE_DIR, "static", "profile_photos")
os.makedirs(PHOTO_DIR, exist_ok=True)

MAX_UPLOAD_BYTES = 5 * 1024 * 1024


# ---------------------------------------------------------------------------
# Home
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def home(request: Request, db: Session = Depends(get_db)):
    sellers = db.query(models.Seller).order_by(models.Seller.registration_date.desc()).all()
    rows = [
        {
            "seller_id": s.seller_id,
            "name": decrypt(s.name_enc),
            "status": s.status,
            "registration_date": s.registration_date,
        }
        for s in sellers
    ]
    return templates.TemplateResponse("home.html", {"request": request, "sellers": rows})


# ---------------------------------------------------------------------------
# Step 1: Registration
# ---------------------------------------------------------------------------
@app.get("/register", response_class=HTMLResponse)
def registration_form(request: Request):
    return templates.TemplateResponse("register.html", {"request": request, "error": None})


@app.post("/register")
def submit_registration(
    request: Request,
    full_name: str = Form(...),
    dob: str = Form(...),
    gender: str = Form(...),
    address: str = Form(...),
    pin_code: str = Form(...),
    state: str = Form(...),
    district: str = Form(...),
    profile_photo: UploadFile = File(None),
    db: Session = Depends(get_db),
):
    if not (pin_code.isdigit() and len(pin_code) == 6):
        return templates.TemplateResponse(
            "register.html", {"request": request, "error": "Enter a valid 6-digit PIN code."}
        )

    seller = models.Seller(
        name_enc=encrypt(full_name.strip()),
        dob_enc=encrypt(dob.strip()),
        gender_enc=encrypt(gender.strip()),
        address_enc=encrypt(address.strip()),
        pin_code=pin_code.strip(),
        state=state.strip(),
        district=district.strip(),
        status="Pending",
    )
    db.add(seller)
    db.commit()
    db.refresh(seller)

    if profile_photo and profile_photo.filename:
        ext = os.path.splitext(profile_photo.filename)[1].lower()
        if ext in (".jpg", ".jpeg", ".png"):
            dest = os.path.join(PHOTO_DIR, f"{seller.seller_id}{ext}")
            with open(dest, "wb") as f:
                shutil.copyfileobj(profile_photo.file, f)
            seller.photo_path = f"profile_photos/{seller.seller_id}{ext}"
            db.commit()

    return RedirectResponse(url=f"/upload/{seller.seller_id}", status_code=303)


# ---------------------------------------------------------------------------
# Step 2-9: Upload Offline e-KYC ZIP, verify, compare
# ---------------------------------------------------------------------------
@app.get("/upload/{seller_id}", response_class=HTMLResponse)
def upload_form(request: Request, seller_id: str, db: Session = Depends(get_db)):
    seller = db.get(models.Seller, seller_id)
    if not seller:
        raise HTTPException(404, "Seller not found")
    return templates.TemplateResponse(
        "upload.html",
        {"request": request, "seller_id": seller_id, "seller_name": decrypt(seller.name_enc), "error": None},
    )


@app.post("/upload/{seller_id}")
async def submit_upload(
    request: Request,
    seller_id: str,
    share_code: str = Form(...),
    mobile: str = Form(...),
    email: str = Form(...),
    ekyc_zip: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    seller = db.get(models.Seller, seller_id)
    if not seller:
        raise HTTPException(404, "Seller not found")

    def fail(message: str):
        return templates.TemplateResponse(
            "upload.html",
            {
                "request": request,
                "seller_id": seller_id,
                "seller_name": decrypt(seller.name_enc),
                "error": message,
            },
        )

    if not normalize_mobile(mobile):
        return fail("Enter a valid mobile number.")

    zip_bytes = await ekyc_zip.read()
    if len(zip_bytes) > MAX_UPLOAD_BYTES:
        return fail("File too large.")
    if not ekyc_zip.filename.lower().endswith(".zip"):
        return fail("Please upload the .zip file downloaded from UIDAI, not an extracted file.")

    # --- Step 3: extract (share code is used in-memory only, never stored) ---
    try:
        xml_bytes = extract_xml_from_zip(zip_bytes, share_code)
    except AadhaarParseError as e:
        return fail(str(e))
    finally:
        del zip_bytes  # drop reference to encrypted ZIP bytes promptly

    # --- Step 4/6: parse ---
    try:
        parsed = parse_offline_xml(xml_bytes)
    except AadhaarParseError as e:
        share_code = None
        return fail(str(e))

    # --- Step 5: verify UIDAI signature ---
    sig_valid, sig_detail = verify_signature(xml_bytes)
    del xml_bytes  # extracted XML is not retained after parsing

    # --- Step 8/9: mobile & email hash verification, per UIDAI's documented
    # algorithm (mobile is iterated + needs the share code; email is a plain
    # SHA-256, no salt). Must happen before we clear share_code below.
    phone_verified, phone_strategy = (False, "Skipped - no hash in XML")
    if parsed.mobile_hash:
        phone_verified, phone_strategy = verify_mobile_hash(mobile, parsed.mobile_hash, parsed.reference_id, share_code)

    email_verified, email_strategy = (False, "Skipped - no hash in XML")
    if parsed.email_hash:
        email_verified, email_strategy = verify_email_hash(email, parsed.email_hash, parsed.reference_id, share_code)

    share_code = None  # never persisted, dereferenced once no longer needed

    # Save mobile/email now that they're verified against the XML (first and
    # only time they're collected).
    seller.phone_enc = encrypt(normalize_mobile(mobile))
    seller.email_enc = encrypt(email.strip().lower())

    # --- Step 7: compare registration vs XML ---
    result = verification.run_comparison(
        registered_name=decrypt(seller.name_enc),
        registered_dob=decrypt(seller.dob_enc),
        registered_gender=decrypt(seller.gender_enc),
        registered_address=decrypt(seller.address_enc),
        registered_pin=seller.pin_code,
        xml_name=parsed.name,
        xml_dob=parsed.dob,
        xml_gender=parsed.gender,
        xml_address=parsed.full_address,
        xml_pin=parsed.pincode,
        phone_verified=phone_verified,
        email_verified=email_verified,
        signature_valid=sig_valid,
    )

    # --- persist (Aadhaar number was never present; nothing to redact there) ---
    existing_xml = db.query(models.OfflineXmlRecord).filter_by(seller_id=seller_id).first()
    if existing_xml:
        db.delete(existing_xml)
        db.flush()

    xml_record = models.OfflineXmlRecord(
        seller_id=seller_id,
        reference_id=parsed.reference_id,
        xml_name_enc=encrypt(parsed.name or ""),
        xml_dob_enc=encrypt(parsed.dob or ""),
        xml_gender_enc=encrypt(parsed.gender or ""),
        xml_address_enc=encrypt(parsed.full_address or ""),
        xml_pin=parsed.pincode,
        photo_base64=parsed.photo_base64,
        phone_hash=parsed.mobile_hash,
        email_hash=parsed.email_hash,
        signature_valid=sig_valid,
        signature_detail=sig_detail,
    )
    db.add(xml_record)

    existing_verification = db.query(models.VerificationResult).filter_by(seller_id=seller_id).first()
    if existing_verification:
        db.delete(existing_verification)
        db.flush()

    verification_row = models.VerificationResult(
        seller_id=seller_id,
        name_match=result.name_match,
        dob_match=result.dob_match,
        gender_match=result.gender_match,
        address_match=result.address_match,
        pin_match=result.pin_match,
        phone_verified=result.phone_verified,
        email_verified=result.email_verified,
        signature_valid=result.signature_valid,
        overall_score=result.overall_score,
        status=result.status,
    )
    db.add(verification_row)

    seller.status = result.status
    db.commit()

    return RedirectResponse(url=f"/dashboard/{seller_id}", status_code=303)


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------
@app.get("/dashboard/{seller_id}", response_class=HTMLResponse)
def dashboard(request: Request, seller_id: str, db: Session = Depends(get_db)):
    seller = db.get(models.Seller, seller_id)
    if not seller:
        raise HTTPException(404, "Seller not found")

    xml_record = db.query(models.OfflineXmlRecord).filter_by(seller_id=seller_id).first()
    result = db.query(models.VerificationResult).filter_by(seller_id=seller_id).first()

    if not xml_record or not result:
        return RedirectResponse(url=f"/upload/{seller_id}", status_code=303)

    context = {
        "request": request,
        "seller": {
            "seller_id": seller.seller_id,
            "registration_date": seller.registration_date,
            "status": seller.status,
            "name": decrypt(seller.name_enc),
            "dob": decrypt(seller.dob_enc),
            "gender": decrypt(seller.gender_enc),
            "phone": decrypt(seller.phone_enc),
            "email": decrypt(seller.email_enc),
            "address": decrypt(seller.address_enc),
            "pin_code": seller.pin_code,
            "photo_path": seller.photo_path,
        },
        "xml": {
            "reference_id": xml_record.reference_id,
            "name": decrypt(xml_record.xml_name_enc),
            "dob": decrypt(xml_record.xml_dob_enc),
            "gender": decrypt(xml_record.xml_gender_enc),
            "address": decrypt(xml_record.xml_address_enc),
            "pin": xml_record.xml_pin,
            "photo_base64": xml_record.photo_base64,
            "signature_valid": xml_record.signature_valid,
            "signature_detail": xml_record.signature_detail,
        },
        "result": {
            "name_match": result.name_match,
            "dob_match": result.dob_match,
            "gender_match": result.gender_match,
            "address_match": result.address_match,
            "pin_match": result.pin_match,
            "phone_verified": result.phone_verified,
            "email_verified": result.email_verified,
            "signature_valid": result.signature_valid,
            "overall_score": result.overall_score,
            "status": result.status,
        },
    }
    return templates.TemplateResponse("dashboard.html", context)
