"""
Comparison engine: registration data vs Aadhaar Offline XML data.

Scoring is a transparent, additive rubric (not a black box) so the
dashboard can show exactly why a seller landed at a given score.
"""
import datetime
import re
from dataclasses import dataclass

MATCH = "Matched"
PARTIAL = "Partially Matched"
MISMATCH = "Mismatch"

# Weight of each check toward the overall 0-100 score.
WEIGHTS = {
    "signature": 30,
    "name": 15,
    "dob": 15,
    "gender": 5,
    "address": 10,
    "pin": 5,
    "phone": 10,
    "email": 10,
}


def _normalize(text: str) -> str:
    if not text:
        return ""
    text = text.lower().strip()
    text = re.sub(r"[^a-z0-9\s]", "", text)
    text = re.sub(r"\s+", " ", text)
    return text


def _token_overlap_ratio(a: str, b: str) -> float:
    ta, tb = set(_normalize(a).split()), set(_normalize(b).split())
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / max(len(ta), len(tb))


def compare_text_field(registered: str, xml_value: str, partial_threshold: float = 0.5) -> str:
    if not xml_value:
        return MISMATCH
    if _normalize(registered) == _normalize(xml_value):
        return MATCH
    ratio = _token_overlap_ratio(registered, xml_value)
    if ratio >= partial_threshold:
        return PARTIAL
    return MISMATCH


def compare_pin(registered_pin: str, xml_pin: str) -> str:
    if not xml_pin:
        return MISMATCH
    return MATCH if (registered_pin or "").strip() == xml_pin.strip() else MISMATCH


_DOB_FORMATS = ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%Y/%m/%d", "%d-%m-%y")


def _parse_dob(value: str):
    value = (value or "").strip()
    for fmt in _DOB_FORMATS:
        try:
            return datetime.datetime.strptime(value, fmt).date()
        except ValueError:
            continue
    return None


def compare_dob(registered_dob: str, xml_dob: str) -> str:
    """DOB strings may come as DD-MM-YYYY or YYYY-MM-DD depending on source -
    parse both to actual dates rather than comparing strings/digits."""
    if not xml_dob:
        return MISMATCH
    reg_date = _parse_dob(registered_dob)
    xml_date = _parse_dob(xml_dob)
    if reg_date and xml_date:
        return MATCH if reg_date == xml_date else MISMATCH
    # Couldn't confidently parse one side - fall back to a digit-permutation
    # heuristic so an unusual format still surfaces as "worth a look" rather
    # than a hard mismatch.
    reg_digits = re.sub(r"\D", "", registered_dob or "")
    xml_digits = re.sub(r"\D", "", xml_dob or "")
    if reg_digits and reg_digits == xml_digits:
        return MATCH
    if reg_digits and sorted(reg_digits) == sorted(xml_digits):
        return PARTIAL
    return MISMATCH


@dataclass
class ComparisonResult:
    name_match: str
    dob_match: str
    gender_match: str
    address_match: str
    pin_match: str
    phone_verified: bool
    email_verified: bool
    signature_valid: bool
    overall_score: int
    status: str


def _field_score(match_label: str, weight: int) -> float:
    if match_label == MATCH:
        return weight
    if match_label == PARTIAL:
        return weight * 0.5
    return 0.0


def run_comparison(
    *,
    registered_name: str,
    registered_dob: str,
    registered_gender: str,
    registered_address: str,
    registered_pin: str,
    xml_name: str,
    xml_dob: str,
    xml_gender: str,
    xml_address: str,
    xml_pin: str,
    phone_verified: bool,
    email_verified: bool,
    signature_valid: bool,
) -> ComparisonResult:
    name_match = compare_text_field(registered_name, xml_name)
    dob_match = compare_dob(registered_dob, xml_dob)
    gender_match = compare_text_field(registered_gender, xml_gender)
    address_match = compare_text_field(registered_address, xml_address, partial_threshold=0.35)
    pin_match = compare_pin(registered_pin, xml_pin)

    score = 0.0
    score += WEIGHTS["signature"] if signature_valid else 0.0
    score += _field_score(name_match, WEIGHTS["name"])
    score += _field_score(dob_match, WEIGHTS["dob"])
    score += _field_score(gender_match, WEIGHTS["gender"])
    score += _field_score(address_match, WEIGHTS["address"])
    score += _field_score(pin_match, WEIGHTS["pin"])
    score += WEIGHTS["phone"] if phone_verified else 0.0
    score += WEIGHTS["email"] if email_verified else 0.0

    overall_score = round(score)

    all_fields_ok = (
        signature_valid
        and name_match == MATCH
        and dob_match == MATCH
        and gender_match == MATCH
        and address_match == MATCH
        and pin_match == MATCH
        and phone_verified
        and email_verified
    )

    if not signature_valid:
        status = "Rejected"
    elif all_fields_ok:
        status = "Verified"
    elif overall_score >= 60:
        status = "Needs Review"
    else:
        status = "Rejected"

    return ComparisonResult(
        name_match=name_match,
        dob_match=dob_match,
        gender_match=gender_match,
        address_match=address_match,
        pin_match=pin_match,
        phone_verified=phone_verified,
        email_verified=email_verified,
        signature_valid=signature_valid,
        overall_score=overall_score,
        status=status,
    )
