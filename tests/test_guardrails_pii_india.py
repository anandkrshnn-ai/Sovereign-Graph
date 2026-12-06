"""India PII pack: Aadhaar (Verhoeff), PAN, GSTIN (mod-36), IFSC, UPI, +91 phones, EPIC, passport, DL."""
import re

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sovereign_guardrails import (
    AccessRequest,
    GuardrailEngine,
    PIIType,
    PolicyEngine,
    aadhaar_valid,
    gstin_check_char,
    gstin_valid,
    normalize_in_phone,
    pan_valid,
    redact_text,
    scan_text,
    types_for_packs,
    verhoeff_check_digit,
    verhoeff_valid,
)


def make_aadhaar(first11: str) -> str:
    return first11 + str(verhoeff_check_digit(first11))


VALID_AADHAAR = make_aadhaar("49183750264")  # synthetic, checksum-valid
assert verhoeff_valid(VALID_AADHAAR)


def types(text, **kw):
    return [f.type for f in scan_text(text, **kw)]


# ---- Aadhaar: >= 10 cases, >= 5 negatives -----------------------------------------------------
@pytest.mark.parametrize("text", [
    VALID_AADHAAR,
    f"{VALID_AADHAAR[:4]} {VALID_AADHAAR[4:8]} {VALID_AADHAAR[8:]}",
    f"{VALID_AADHAAR[:4]}-{VALID_AADHAAR[4:8]}-{VALID_AADHAAR[8:]}",
    f"Aadhaar: {VALID_AADHAAR}.",
    make_aadhaar("73920018465"),
    make_aadhaar("50617283946"),
])
def test_aadhaar_positive(text):
    assert PIIType.AADHAAR in types(text)


@pytest.mark.parametrize("text", [
    VALID_AADHAAR[:-1] + str((int(VALID_AADHAAR[-1]) + 1) % 10),  # wrong check digit
    "1" + VALID_AADHAAR[1:],                                      # first digit 0/1 is never issued
    "0" + VALID_AADHAAR[1:],
    "order #458912763301 shipped",                                # 12-digit order number, fails Verhoeff
    "invoice 300000000018",                                       # 12-digit invoice number
    "222222222222",                                               # obvious test number (repeated digit)
    "234567890123",                                               # sequential run
    f"{VALID_AADHAAR[:4]} {VALID_AADHAAR[4:8]}-{VALID_AADHAAR[8:]}",  # mixed separators
    VALID_AADHAAR + "7",                                          # 13 digits
])
def test_aadhaar_negative(text):
    assert PIIType.AADHAAR not in types(text)


def test_aadhaar_obvious_test_numbers_rejected_even_if_checksum_passes():
    # find checksum-valid dummy numbers of each obvious shape, then show they are still rejected
    repeated_block = next(b * 3 for b in (f"{i:04d}" for i in range(2000, 10000)) if verhoeff_valid(b * 3))
    assert verhoeff_valid(repeated_block) and not aadhaar_valid(repeated_block)
    assert PIIType.AADHAAR not in types(f"id {repeated_block}")
    # sequential runs (ascending / descending) are refused too (none happens to pass Verhoeff anyway)
    for start in range(2, 10):
        for step in (1, 9):
            assert not aadhaar_valid("".join(str((start + k * step) % 10) for k in range(12)))
    for d in "23456789":
        assert not aadhaar_valid(d * 12)


def test_aadhaar_preview_is_masked():
    f = scan_text(f"id {VALID_AADHAAR}")[0]
    assert f.preview == "XXXX-XXXX-" + VALID_AADHAAR[-4:] and VALID_AADHAAR[:8] not in f.preview


# ---- PAN (4th-character holder type) ----------------------------------------------------------
@pytest.mark.parametrize("pan,ok", [
    ("ABCPE1234F", True), ("AAACB1234K", True), ("AAAHT0001Z", True), ("AAAGL4321Q", True),
    ("ABCXE1234F", False),  # X is not a holder type
    ("ABCDE1234F", False),  # D is not a holder type
    ("ABCP1234F", False), ("abcpe1234f", False),
])
def test_pan_holder_type(pan, ok):
    assert pan_valid(pan) is ok
    assert (PIIType.PAN in types(f"pan {pan}")) is ok


# ---- GSTIN (with checksum) ----------------------------------------------------------------------
def test_gstin_checksum():
    assert gstin_check_char("27AAPFU0939F1Z") == "V"
    assert gstin_valid("27AAPFU0939F1ZV")
    assert types("GST 27AAPFU0939F1ZV") == [PIIType.GSTIN]  # embedded PAN is not double-reported
    assert not gstin_valid("27AAPFU0939F1ZW")  # wrong check char
    assert PIIType.GSTIN not in types("GST 27AAPFU0939F1ZW")
    assert not gstin_valid("40AAPFU0939F1Z" + gstin_check_char("40AAPFU0939F1Z"))  # invalid state code


# ---- the rest of the pack ---------------------------------------------------------------------
@pytest.mark.parametrize("text,expected", [
    ("IFSC HDFC0001234", PIIType.IFSC),
    ("pay ravi.kumar@okicici", PIIType.UPI),
    ("upi 9876543210@ybl", PIIType.UPI),
    ("call +91 98765 43210", PIIType.IN_PHONE),
    ("call +91-9876543210", PIIType.IN_PHONE),
    ("call 919876543210", PIIType.IN_PHONE),
    ("call 09876543210", PIIType.IN_PHONE),
    ("EPIC ABC1234567", PIIType.VOTER_ID),
    ("passport J8369854", PIIType.IN_PASSPORT),
    ("DL MH12 20110012345", PIIType.IN_DRIVING_LICENCE),
    ("DL KA-01-2019-1234567", PIIType.IN_DRIVING_LICENCE),
])
def test_in_pack_positive(text, expected):
    assert expected in types(text)


@pytest.mark.parametrize("text,unexpected", [
    ("IFSC HDFC1001234", PIIType.IFSC),           # 5th char must be 0
    ("mail ravi@example.com", PIIType.UPI),       # an email, not a VPA
    ("call +91 58765 43210", PIIType.IN_PHONE),   # mobiles start 6-9
    ("passport Q8369854", PIIType.IN_PASSPORT),   # Q is not a passport series letter
    ("DL ZZ12 20110012345", PIIType.IN_DRIVING_LICENCE),  # unknown state code
    ("DL MH12 18110012345", PIIType.IN_DRIVING_LICENCE),  # implausible year
])
def test_in_pack_negative(text, unexpected):
    assert unexpected not in types(text)


def test_email_still_email_not_upi():
    assert types("write to ravi@example.com") == [PIIType.EMAIL]


def test_in_phone_normalisation():
    for raw in ("+91 98765 43210", "+919876543210", "91-98765-43210", "09876543210", "9876543210"):
        assert normalize_in_phone(raw) == "+919876543210"
    assert normalize_in_phone("12345") is None
    f = scan_text("call +91 98765 43210")[0]
    assert f.preview == "+91********10"


# ---- packs ------------------------------------------------------------------------------------
def test_pack_toggles():
    text = f"ssn 123-45-6789 aadhaar {VALID_AADHAAR} mail a@b.com"
    assert set(types(text)) == {PIIType.SSN, PIIType.AADHAAR, PIIType.EMAIL}  # both packs on by default
    us_only = set(types(text, packs=["US"]))
    assert PIIType.AADHAAR not in us_only and {PIIType.SSN, PIIType.EMAIL} <= us_only
    assert set(types(text, packs=["in"])) == {PIIType.AADHAAR, PIIType.EMAIL}
    assert set(types(text, packs=[])) == {PIIType.EMAIL}  # core only
    with pytest.raises(ValueError):
        types_for_packs(["EU"])


def test_policy_file_toggles_packs_and_aadhaar_is_high_risk():
    eng_in = GuardrailEngine(policy=PolicyEngine.from_dict({"rules": [r.model_dump() for r in PolicyEngine().rules]}))
    res = eng_in.evaluate(AccessRequest(roles=["analyst"]), content=f"id {VALID_AADHAAR}")
    assert res.decision.decision.value == "REJECT" and res.decision.deciding_rule == "reject-high-risk-pii"
    eng_us = GuardrailEngine(policy=PolicyEngine.from_dict(
        {"rules": [r.model_dump() for r in PolicyEngine().rules], "pii_packs": ["US"]}))
    res = eng_us.evaluate(AccessRequest(roles=["analyst"]), content=f"id {VALID_AADHAAR}")
    assert all(f["type"] != "aadhaar" for f in res.pii)  # IN pack switched off by policy
    with pytest.raises(ValueError):
        PolicyEngine(pii_packs=["XX"])


def test_redaction_never_leaves_raw_values():
    text = f"Aadhaar {VALID_AADHAAR}, PAN ABCPE1234F, GSTIN 27AAPFU0939F1ZV, UPI ravi@okaxis"
    red, findings = redact_text(text)
    assert len(findings) == 4
    for raw in (VALID_AADHAAR, "ABCPE1234F", "27AAPFU0939F1ZV", "ravi@okaxis"):
        assert raw not in red
        assert all(raw not in f.preview for f in findings)


# ---- property / fuzz tests --------------------------------------------------------------------
body11 = st.from_regex(r"[2-9][0-9]{10}", fullmatch=True)


@settings(max_examples=300, deadline=None)
@given(body11)
def test_property_generated_aadhaar_detected_and_single_digit_errors_caught(b):
    n = make_aadhaar(b)
    assert verhoeff_valid(n)
    if aadhaar_valid(n):
        assert PIIType.AADHAAR in types(f"x {n} y")
    # Verhoeff detects every single-digit substitution
    for i in range(12):
        for d in "0123456789":
            if d != n[i]:
                assert not verhoeff_valid(n[:i] + d + n[i + 1:])
                break


@settings(max_examples=200, deadline=None)
@given(st.from_regex(r"(0[1-9]|[12][0-9]|3[0-8])[A-Z]{3}[PCHFATBLJG][A-Z][0-9]{4}[A-Z][1-9A-Z]Z", fullmatch=True))
def test_property_generated_gstin_valid_and_wrong_check_rejected(first14):
    good = first14 + gstin_check_char(first14)
    assert gstin_valid(good) and PIIType.GSTIN in types(f"gst {good}")
    bad = first14 + ("A" if good[-1] != "A" else "B")
    assert not gstin_valid(bad)


@settings(max_examples=300, deadline=None)
@given(st.text(alphabet=st.sampled_from(list("0123456789 -+@.ABCPEZJKMHabcxyz:#\n")), max_size=120))
def test_fuzz_scan_is_total_non_overlapping_and_masked(text):
    findings = scan_text(text)
    prev_end = -1
    for f in findings:
        assert 0 <= f.start < f.end <= len(text)
        assert f.start >= prev_end
        prev_end = f.end
        raw = text[f.start:f.end]
        if len(re.sub(r"\W", "", raw)) > 4:
            assert f.preview != raw
    red, _ = redact_text(text)
    assert isinstance(red, str)
