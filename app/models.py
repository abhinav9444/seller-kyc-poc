import datetime
import uuid

from sqlalchemy import Column, String, DateTime, Boolean, Integer, ForeignKey, Text
from sqlalchemy.orm import relationship

from .database import Base


def gen_id() -> str:
    return uuid.uuid4().hex[:12]


class Seller(Base):
    __tablename__ = "sellers"

    seller_id = Column(String, primary_key=True, default=gen_id)
    registration_date = Column(DateTime, default=datetime.datetime.utcnow)

    # Encrypted-at-rest fields (see crypto_utils). Stored as ciphertext strings.
    name_enc = Column(Text, nullable=False)
    dob_enc = Column(Text, nullable=False)
    gender_enc = Column(Text, nullable=False)
    phone_enc = Column(Text, nullable=True)
    email_enc = Column(Text, nullable=True)
    address_enc = Column(Text, nullable=False)

    pin_code = Column(String, nullable=False)
    state = Column(String, nullable=False)
    district = Column(String, nullable=False)
    photo_path = Column(String, nullable=True)

    status = Column(String, default="Pending")  # Pending / Verified / Needs Review / Rejected

    xml_record = relationship("OfflineXmlRecord", back_populates="seller", uselist=False)
    verification = relationship("VerificationResult", back_populates="seller", uselist=False)


class OfflineXmlRecord(Base):
    __tablename__ = "offline_xml_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    seller_id = Column(String, ForeignKey("sellers.seller_id"), nullable=False, unique=True)

    reference_id = Column(String, nullable=True)  # last 4 digits of Aadhaar are embedded here by UIDAI

    xml_name_enc = Column(Text, nullable=True)
    xml_dob_enc = Column(Text, nullable=True)
    xml_gender_enc = Column(Text, nullable=True)
    xml_address_enc = Column(Text, nullable=True)
    xml_pin = Column(String, nullable=True)

    photo_base64 = Column(Text, nullable=True)  # small JPEG, kept as-is for MVP display

    phone_hash = Column(String, nullable=True)
    email_hash = Column(String, nullable=True)

    signature_valid = Column(Boolean, default=False)
    signature_detail = Column(String, nullable=True)  # human-readable reason

    verified_at = Column(DateTime, default=datetime.datetime.utcnow)

    seller = relationship("Seller", back_populates="xml_record")


class VerificationResult(Base):
    __tablename__ = "verification_results"

    id = Column(Integer, primary_key=True, autoincrement=True)
    seller_id = Column(String, ForeignKey("sellers.seller_id"), nullable=False, unique=True)

    name_match = Column(String, default="Not Checked")   # Matched / Partially Matched / Mismatch
    dob_match = Column(String, default="Not Checked")
    gender_match = Column(String, default="Not Checked")
    address_match = Column(String, default="Not Checked")
    pin_match = Column(String, default="Not Checked")

    phone_verified = Column(Boolean, default=False)
    email_verified = Column(Boolean, default=False)
    signature_valid = Column(Boolean, default=False)

    overall_score = Column(Integer, default=0)  # 0-100
    status = Column(String, default="Rejected")  # Verified / Needs Review / Rejected

    seller = relationship("Seller", back_populates="verification")
