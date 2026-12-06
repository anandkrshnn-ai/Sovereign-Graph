"""PII detection and redaction (SSN, email, phone, credit card).

Detection is regex-based with validation to cut false positives:

* credit cards must pass the Luhn checksum and have 13-19 digits
* SSNs must not use invalid area/group/serial blocks (000, 666, 9xx, 00, 0000)
* phone numbers need 10-15 digits (NANP or E.164-style)

Findings never carry the raw matched value; only a masked preview, so scan
results are safe to log.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Iterable, Optional


class PIIType(str, Enum):
    SSN = "ssn"
    EMAIL = "email"
    PHONE = "phone"
    CREDIT_CARD = "credit_card"


#: PII types considered high-risk by the default policy.
HIGH_RISK_TYPES = frozenset({PIIType.SSN, PIIType.CREDIT_CARD})

_EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w-])")
_SSN_RE = re.compile(r"(?<![\d-])(\d{3})[- ](\d{2})[- ](\d{4})(?![\d-])")
_CARD_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
_PHONE_RE = re.compile(
    r"(?<![\w-])(?:\+?\d{1,3}[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]?\d{3}[ .-]?\d{4}(?![\w-])"
)


@dataclass(frozen=True)
class PIIFinding:
    type: PIIType
    start: int
    end: int
    preview: str  # masked preview, never the raw value

    def to_dict(self) -> dict:
        return {"type": self.type.value, "start": self.start, "end": self.end, "preview": self.preview}


def luhn_valid(number: str) -> bool:
    """Return True if the digit string passes the Luhn checksum."""
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _ssn_valid(area: str, group: str, serial: str) -> bool:
    if area in ("000", "666") or area.startswith("9"):
        return False
    return group != "00" and serial != "0000"


def _mask(value: str, keep_last: int = 0) -> str:
    alnum = [c for c in value if c.isalnum()]
    keep = alnum[-keep_last:] if keep_last else []
    return "*" * (len(alnum) - len(keep)) + "".join(keep)


def _mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    return f"{local[:1]}***@{domain}"


def scan_text(text: str, types: Optional[Iterable[PIIType]] = None) -> list[PIIFinding]:
    """Scan ``text`` and return non-overlapping findings sorted by position."""
    wanted = set(types) if types is not None else set(PIIType)
    candidates: list[PIIFinding] = []

    if PIIType.EMAIL in wanted:
        for m in _EMAIL_RE.finditer(text):
            candidates.append(PIIFinding(PIIType.EMAIL, m.start(), m.end(), _mask_email(m.group())))
    if PIIType.SSN in wanted:
        for m in _SSN_RE.finditer(text):
            if _ssn_valid(*m.groups()):
                candidates.append(PIIFinding(PIIType.SSN, m.start(), m.end(), "***-**-" + m.group(3)))
    if PIIType.CREDIT_CARD in wanted:
        for m in _CARD_RE.finditer(text):
            if luhn_valid(m.group()):
                candidates.append(PIIFinding(PIIType.CREDIT_CARD, m.start(), m.end(), _mask(m.group(), 4)))
    if PIIType.PHONE in wanted:
        for m in _PHONE_RE.finditer(text):
            digits = re.sub(r"\D", "", m.group())
            if 10 <= len(digits) <= 15:
                candidates.append(PIIFinding(PIIType.PHONE, m.start(), m.end(), _mask(m.group(), 2)))

    # Resolve overlaps: priority card > ssn > email > phone, then earlier start.
    priority = {PIIType.CREDIT_CARD: 0, PIIType.SSN: 1, PIIType.EMAIL: 2, PIIType.PHONE: 3}
    candidates.sort(key=lambda f: (priority[f.type], f.start))
    accepted: list[PIIFinding] = []
    for f in candidates:
        if all(f.end <= a.start or f.start >= a.end for a in accepted):
            accepted.append(f)
    return sorted(accepted, key=lambda f: f.start)


def pii_types_in(text: str) -> set[PIIType]:
    return {f.type for f in scan_text(text)}


def redact_text(text: str, types: Optional[Iterable[PIIType]] = None, placeholder: str = "[REDACTED:{type}]") -> tuple[str, list[PIIFinding]]:
    """Replace every finding with ``placeholder`` (``{type}`` is substituted)."""
    findings = scan_text(text, types)
    out, pos = [], 0
    for f in findings:
        out.append(text[pos:f.start])
        out.append(placeholder.format(type=f.type.value.upper()))
        pos = f.end
    out.append(text[pos:])
    return "".join(out), findings
