from sovereign_guardrails import PIIType, luhn_valid, redact_text, scan_text


def types(text):
    return {f.type for f in scan_text(text)}


def test_luhn():
    assert luhn_valid("4111 1111 1111 1111")
    assert not luhn_valid("4111 1111 1111 1112")
    assert not luhn_valid("1234")


def test_detects_each_type():
    assert types("mail me at jane.doe+x@example.co.uk") == {PIIType.EMAIL}
    assert types("SSN 123-45-6789 on file") == {PIIType.SSN}
    assert types("card 4111-1111-1111-1111") == {PIIType.CREDIT_CARD}
    assert types("call (415) 555-2671 now") == {PIIType.PHONE}
    assert types("call +1 415.555.2671") == {PIIType.PHONE}


def test_false_positives_avoided():
    assert not scan_text("order 4111 1111 1111 1112 failed")  # fails Luhn
    assert not scan_text("SSN 000-12-3456 and 666-12-3456 and 900-12-3456")  # invalid blocks
    assert not scan_text("version 1.2.3, id 12345")


def test_card_not_double_reported_as_phone():
    found = scan_text("pay with 4111111111111111")
    assert [f.type for f in found] == [PIIType.CREDIT_CARD]


def test_findings_never_contain_raw_value():
    f = scan_text("ssn 123-45-6789 card 4111111111111111 jane@example.com")
    blob = str([x.to_dict() for x in f])
    for raw in ("123-45-6789", "4111111111111111", "jane@example.com"):
        assert raw not in blob


def test_redaction():
    out, found = redact_text("Email jane@example.com, SSN 123-45-6789.")
    assert out == "Email [REDACTED:EMAIL], SSN [REDACTED:SSN]."
    assert len(found) == 2
    out2, _ = redact_text("a@b.io", placeholder="***")
    assert out2 == "***"


def test_type_filter():
    assert types("jane@example.com 123-45-6789") == {PIIType.EMAIL, PIIType.SSN}
    assert {f.type for f in scan_text("jane@example.com 123-45-6789", [PIIType.EMAIL])} == {PIIType.EMAIL}
