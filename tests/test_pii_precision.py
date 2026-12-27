"""Issue #16: UPI PSP allowlist and Aadhaar context scoring.

Detection drives redaction on reads, so the first group of tests pins what must STILL be redacted by default.
Confidence only changes what the opt-in ``min_confidence="high"`` mode reports; it never changes the default.
"""
import pytest

from sovereign_guardrails.pii import (
    KNOWN_UPI_HANDLES,
    PIIType,
    redact_text,
    scan_text,
    verhoeff_check_digit,
)


def aadhaar(first11: str = "49183750264") -> str:
    return first11 + str(verhoeff_check_digit(first11))


A = aadhaar()
A_GROUPED = f"{A[:4]} {A[4:8]} {A[8:]}"


def kinds(text, **kw):
    return [(f.type, f.confidence) for f in scan_text(text, **kw)]


# ---- fail-closed pins: default behaviour must not stop redacting anything it redacts today ----------
@pytest.mark.parametrize("text", [
    f"ref {A}",                       # bare, no context
    f"{A}",
    f"invoice number {A} raised",     # business-looking context, still Verhoeff-valid
    f"aadhaar {A}", f"UID on file: {A}", f"customer kyc ref {A} verified", A_GROUPED,
])
def test_default_still_redacts_every_checksum_valid_aadhaar(text):
    out, findings = redact_text(text)
    assert A not in out and A_GROUPED not in out
    assert [f.type for f in findings] == [PIIType.AADHAAR]


@pytest.mark.parametrize("text", [
    "pay ram@okhdfcbank", "vpa priya.s@ybl", "upi 9876543210@paytm",
    "pay ram@newpsp",                 # unknown handle: still redacted by default (fail closed)
    "ping team@internal about it",    # unknown handle, existing behaviour preserved
])
def test_default_still_redacts_every_handle_it_redacted_before(text):
    out, findings = redact_text(text)
    assert [f.type for f in findings] == [PIIType.UPI] and "[REDACTED:UPI]" in out


# ---- confidence model --------------------------------------------------------------------------
@pytest.mark.parametrize("text", [
    f"aadhaar {A}", f"UID on file: {A}", f"customer kyc ref {A} verified", f"{A} is the Aadhar number",
    f"ref {A_GROUPED}",               # 4-4-4 grouping is an identifier-style layout
    f"uid: {A}",
])
def test_aadhaar_with_context_or_grouping_is_high(text):
    assert kinds(text) == [(PIIType.AADHAAR, "high")]


@pytest.mark.parametrize("text", [
    f"ref {A}", f"invoice number {A} raised", f"order id {A} dispatched", f"{A}",
    "x" * 80 + f" aadhaar {'y' * 80} {A}",   # label too far away to count
    f"guid {A}",                              # 'uid' inside another word is not a label
])
def test_bare_aadhaar_is_low(text):
    assert kinds(text) == [(PIIType.AADHAAR, "low")]


def test_strict_mode_drops_only_low_confidence_findings():
    assert kinds(f"ref {A}", min_confidence="high") == []
    assert kinds(f"aadhaar {A}", min_confidence="high") == [(PIIType.AADHAAR, "high")]
    # strict mode must not touch other high-risk types
    assert kinds("mail a@b.com", min_confidence="high") == [(PIIType.EMAIL, "high")]


def test_unknown_min_confidence_is_rejected():
    with pytest.raises(ValueError):
        scan_text("x", min_confidence="medium")


@pytest.mark.parametrize("handle", ["okhdfcbank", "okicici", "oksbi", "okaxis", "ybl", "paytm", "ibl", "axl", "apl"])
def test_upi_allowlisted_psp_is_high(handle):
    assert handle in KNOWN_UPI_HANDLES
    assert kinds(f"pay ram@{handle}") == [(PIIType.UPI, "high")]


def test_upi_allowlist_is_case_insensitive():
    assert kinds("pay Ram@YBL") == [(PIIType.UPI, "high")]


@pytest.mark.parametrize("text", ["ping team@internal", "alerts@corp now", "pay ram@newpsp"])
def test_upi_unknown_handle_is_low(text):
    assert [c for _, c in kinds(text)] == ["low"]


def test_upi_strict_mode_ignores_unknown_handles_only():
    assert kinds("ping team@internal", min_confidence="high") == []
    assert kinds("pay ram@ybl", min_confidence="high") == [(PIIType.UPI, "high")]


@pytest.mark.parametrize("text", [
    "mail team@internal.example.com", "a@b.co", "ram@ybl.example.com", "ram@ybl.in", "ram@okhdfcbank.com",
])
def test_dotted_domain_is_never_upi(text):
    assert PIIType.UPI not in {t for t, _ in kinds(text)}


def test_email_is_still_email_with_high_confidence():
    assert kinds("write to ops@acme-retail.co.in") == [(PIIType.EMAIL, "high")]


def test_findings_never_carry_confidence_in_serialised_form():
    """The wire format of a finding is unchanged (no schema change); confidence is an in-process attribute."""
    f = scan_text(f"ref {A}")[0]
    assert set(f.to_dict()) == {"type", "start", "end", "preview"}
