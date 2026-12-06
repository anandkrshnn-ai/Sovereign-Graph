"""PII detection and redaction, organised in toggleable packs.

Packs
-----
* ``CORE`` (always on): email
* ``US``: SSN, phone (NANP / E.164-style), credit card
* ``IN``: Aadhaar, PAN, GSTIN, IFSC, UPI ID, Indian mobile, voter ID (EPIC), passport, driving licence

``US`` and ``IN`` are both enabled by default; pass ``packs=`` to :func:`scan_text` (or set
``pii_packs`` in a policy file / ``SOVEREIGN_PII_PACKS`` for the API) to choose.

Detection is regex-based with validation to cut false positives:

* credit cards must pass the Luhn checksum and have 13-19 digits
* SSNs must not use invalid area/group/serial blocks (000, 666, 9xx, 00, 0000)
* Aadhaar: 12 digits, first digit 2-9, Verhoeff checksum, and obvious test numbers (one repeated digit,
  sequential runs, a repeated 4-digit block) are rejected
* PAN: ``AAAAA9999A`` with a valid 4th-character holder type (P, C, H, F, A, T, B, L, J, G)
* GSTIN: 2-digit state code + PAN + entity code + ``Z`` + mod-36 check character
* Indian mobiles: optional ``+91`` / ``91`` / ``0`` prefix, 10 digits starting 6-9; previews are
  computed from the normalised ``+91XXXXXXXXXX`` form
* driving licence: valid state/UT code + 2-digit RTO + plausible issue year + 7 digits

Findings never carry the raw matched value; only a masked preview, so scan results are safe to log.
Pattern matching is a risk-reduction control, not a compliance guarantee (see docs/limitations.md).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Iterable, Optional


class PIIType(str, Enum):
    # core
    EMAIL = "email"
    # US pack
    SSN = "ssn"
    PHONE = "phone"
    CREDIT_CARD = "credit_card"
    # IN pack
    AADHAAR = "aadhaar"
    PAN = "pan"
    GSTIN = "gstin"
    IFSC = "ifsc"
    UPI = "upi"
    IN_PHONE = "in_phone"
    VOTER_ID = "voter_id"
    IN_PASSPORT = "in_passport"
    IN_DRIVING_LICENCE = "in_driving_licence"


PII_PACKS: dict[str, frozenset[PIIType]] = {
    "CORE": frozenset({PIIType.EMAIL}),
    "US": frozenset({PIIType.SSN, PIIType.PHONE, PIIType.CREDIT_CARD}),
    "IN": frozenset({PIIType.AADHAAR, PIIType.PAN, PIIType.GSTIN, PIIType.IFSC, PIIType.UPI, PIIType.IN_PHONE,
                     PIIType.VOTER_ID, PIIType.IN_PASSPORT, PIIType.IN_DRIVING_LICENCE}),
}
DEFAULT_PACKS: tuple[str, ...] = ("US", "IN")

#: PII types considered high-risk by the default policy (government IDs and payment cards).
HIGH_RISK_TYPES = frozenset({PIIType.SSN, PIIType.CREDIT_CARD, PIIType.AADHAAR, PIIType.PAN, PIIType.IN_PASSPORT,
                             PIIType.VOTER_ID, PIIType.IN_DRIVING_LICENCE})


def types_for_packs(packs: Optional[Iterable[str]] = None) -> set[PIIType]:
    """PII types enabled by ``packs`` (default: US + IN). CORE is always included."""
    chosen = DEFAULT_PACKS if packs is None else tuple(packs)
    out = set(PII_PACKS["CORE"])
    for p in chosen:
        key = p.strip().upper()
        if not key:
            continue
        if key not in PII_PACKS:
            raise ValueError(f"unknown PII pack '{p}'; known packs: {sorted(PII_PACKS)}")
        out |= PII_PACKS[key]
    return out


# ---- patterns -------------------------------------------------------------------------------
_EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w-])")
_SSN_RE = re.compile(r"(?<![\d-])(\d{3})[- ](\d{2})[- ](\d{4})(?![\d-])")
_CARD_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
_PHONE_RE = re.compile(
    r"(?<![\w-])(?:\+?\d{1,3}[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]?\d{3}[ .-]?\d{4}(?![\w-])"
)
_AADHAAR_RE = re.compile(r"(?<![\w-])[2-9]\d{3}([ -]?)\d{4}\1\d{4}(?![\w-])")
_PAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z](?![A-Za-z0-9])")
_GSTIN_RE = re.compile(r"(?<![A-Za-z0-9])(\d{2})[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z][1-9A-Z]Z[0-9A-Z](?![A-Za-z0-9])")
_IFSC_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])")
# UPI VPA: handle@psp, where the PSP part has no dot (that distinguishes it from an email domain).
_UPI_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._-]{1,255}@[A-Za-z][A-Za-z0-9]{1,63}(?![\w@-]|\.[A-Za-z0-9])")
_IN_PHONE_RE = re.compile(r"(?<![\w+])(?:\+91[ -]?|91[ -]?|0)?([6-9]\d{4})[ -]?(\d{5})(?![\w-])")
_VOTER_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}\d{7}(?![A-Za-z0-9])")
_PASSPORT_RE = re.compile(r"(?<![A-Za-z0-9])[A-PR-WY][1-9]\d ?\d{4}[1-9](?![A-Za-z0-9])")
_DL_RE = re.compile(r"(?<![A-Za-z0-9])([A-Z]{2})[ -]?(\d{2})[ -]?((?:19|20)\d{2})[ -]?(\d{7})(?![A-Za-z0-9])")

#: Indian state / union territory codes used on vehicle registrations and driving licences.
IN_STATE_CODES = frozenset(
    "AN AP AR AS BR CG CH DD DL DN GA GJ HP HR JH JK KA KL LA LD MH ML MN MP MZ NL OD OR PB PY RJ SK TN TR TS "
    "UK UP WB".split())


@dataclass(frozen=True)
class PIIFinding:
    type: PIIType
    start: int
    end: int
    preview: str  # masked preview, never the raw value

    def to_dict(self) -> dict:
        return {"type": self.type.value, "start": self.start, "end": self.end, "preview": self.preview}


# ---- validators -----------------------------------------------------------------------------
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


_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_valid(number: str) -> bool:
    """True if the digit string (check digit last) passes the Verhoeff checksum."""
    digits = [int(c) for c in number if c.isdigit()]
    if not digits:
        return False
    c = 0
    for i, d in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][d]]
    return c == 0


def verhoeff_check_digit(number: str) -> int:
    """Check digit to append to ``number`` so the result passes :func:`verhoeff_valid`."""
    c = 0
    for i, d in enumerate(reversed([int(ch) for ch in number if ch.isdigit()])):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][d]]
    return _VERHOEFF_INV[c]


def _is_obvious_test_number(digits: str) -> bool:
    if len(set(digits)) == 1:
        return True  # 222222222222
    steps = {(int(b) - int(a)) % 10 for a, b in zip(digits, digits[1:])}
    if steps in ({1}, {9}):
        return True  # 234567890123 / 987654321098
    if digits[:4] == digits[4:8] == digits[8:]:
        return True  # 234523452345
    return False


def aadhaar_valid(number: str) -> bool:
    """12 digits, first digit 2-9, Verhoeff checksum, and not an obvious test / dummy number."""
    digits = "".join(c for c in number if c.isdigit())
    if len(digits) != 12 or digits[0] in "01":
        return False
    return verhoeff_valid(digits) and not _is_obvious_test_number(digits)


_GSTIN_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_check_char(first14: str) -> str:
    """Mod-36 check character for the first 14 characters of a GSTIN."""
    total = 0
    for i, ch in enumerate(first14.upper()):
        prod = _GSTIN_CHARSET.index(ch) * (2 if i % 2 else 1)
        total += prod // 36 + prod % 36
    return _GSTIN_CHARSET[(36 - total % 36) % 36]


def gstin_valid(gstin: str) -> bool:
    g = gstin.upper()
    if not _GSTIN_RE.fullmatch(g):
        return False
    state = int(g[:2])
    if not (1 <= state <= 38 or state in (97, 99)):
        return False
    return gstin_check_char(g[:14]) == g[14]


def pan_valid(pan: str) -> bool:
    """PAN format ``AAAAA9999A`` whose 4th character is a valid holder type."""
    return bool(_PAN_RE.fullmatch(pan))


def normalize_in_phone(value: str) -> Optional[str]:
    """Normalise an Indian mobile number to ``+91XXXXXXXXXX`` (None if it isn't one)."""
    m = _IN_PHONE_RE.fullmatch(value.strip())
    return f"+91{m.group(1)}{m.group(2)}" if m else None


def _dl_valid(state: str, rto: str, year: str) -> bool:
    return state in IN_STATE_CODES and rto != "00" and 1950 <= int(year) <= 2099


# ---- masking --------------------------------------------------------------------------------
def _mask(value: str, keep_last: int = 0) -> str:
    alnum = [c for c in value if c.isalnum()]
    keep = alnum[-keep_last:] if keep_last else []
    return "*" * (len(alnum) - len(keep)) + "".join(keep)


def _mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    return f"{local[:1]}***@{domain}"


# Overlap resolution: lower number wins (more specific / higher-risk detectors first).
_PRIORITY = {
    PIIType.CREDIT_CARD: 0, PIIType.GSTIN: 1, PIIType.AADHAAR: 2, PIIType.SSN: 3, PIIType.IN_DRIVING_LICENCE: 4,
    PIIType.PAN: 5, PIIType.IN_PASSPORT: 6, PIIType.VOTER_ID: 7, PIIType.IFSC: 8, PIIType.EMAIL: 9,
    PIIType.UPI: 10, PIIType.IN_PHONE: 11, PIIType.PHONE: 12,
}


def scan_text(text: str, types: Optional[Iterable[PIIType]] = None,
              packs: Optional[Iterable[str]] = None) -> list[PIIFinding]:
    """Scan ``text`` and return non-overlapping findings sorted by position.

    ``types`` restricts detection to specific types; ``packs`` (default US + IN) selects packs.
    When both are given, a type must be in both.
    """
    enabled = types_for_packs(packs)
    wanted = enabled & set(types) if types is not None else enabled
    cands: list[PIIFinding] = []

    def add(t: PIIType, m: re.Match, preview: str) -> None:
        cands.append(PIIFinding(t, m.start(), m.end(), preview))

    if PIIType.EMAIL in wanted:
        for m in _EMAIL_RE.finditer(text):
            add(PIIType.EMAIL, m, _mask_email(m.group()))
    if PIIType.SSN in wanted:
        for m in _SSN_RE.finditer(text):
            if _ssn_valid(*m.groups()):
                add(PIIType.SSN, m, "***-**-" + m.group(3))
    if PIIType.CREDIT_CARD in wanted:
        for m in _CARD_RE.finditer(text):
            if luhn_valid(m.group()):
                add(PIIType.CREDIT_CARD, m, _mask(m.group(), 4))
    if PIIType.PHONE in wanted:
        for m in _PHONE_RE.finditer(text):
            digits = re.sub(r"\D", "", m.group())
            if 10 <= len(digits) <= 15:
                add(PIIType.PHONE, m, _mask(m.group(), 2))
    if PIIType.AADHAAR in wanted:
        for m in _AADHAAR_RE.finditer(text):
            if aadhaar_valid(m.group()):
                add(PIIType.AADHAAR, m, "XXXX-XXXX-" + re.sub(r"\D", "", m.group())[-4:])
    if PIIType.GSTIN in wanted:
        for m in _GSTIN_RE.finditer(text):
            if gstin_valid(m.group()):
                add(PIIType.GSTIN, m, m.group()[:2] + "*" * 11 + m.group()[-2:])
    if PIIType.PAN in wanted:
        for m in _PAN_RE.finditer(text):
            add(PIIType.PAN, m, _mask(m.group(), 1))
    if PIIType.IFSC in wanted:
        for m in _IFSC_RE.finditer(text):
            add(PIIType.IFSC, m, m.group()[:4] + "*******")
    if PIIType.UPI in wanted:
        for m in _UPI_RE.finditer(text):
            local, _, psp = m.group().partition("@")
            add(PIIType.UPI, m, f"{local[:1]}***@{psp}")
    if PIIType.IN_PHONE in wanted:
        for m in _IN_PHONE_RE.finditer(text):
            add(PIIType.IN_PHONE, m, "+91" + _mask(m.group(1) + m.group(2), 2))
    if PIIType.VOTER_ID in wanted:
        for m in _VOTER_RE.finditer(text):
            add(PIIType.VOTER_ID, m, _mask(m.group(), 3))
    if PIIType.IN_PASSPORT in wanted:
        for m in _PASSPORT_RE.finditer(text):
            add(PIIType.IN_PASSPORT, m, _mask(m.group(), 2))
    if PIIType.IN_DRIVING_LICENCE in wanted:
        for m in _DL_RE.finditer(text):
            if _dl_valid(m.group(1), m.group(2), m.group(3)):
                add(PIIType.IN_DRIVING_LICENCE, m, m.group(1) + "*" * 9 + m.group(4)[-4:])

    cands.sort(key=lambda f: (_PRIORITY[f.type], f.start))
    accepted: list[PIIFinding] = []
    for f in cands:
        if all(f.end <= a.start or f.start >= a.end for a in accepted):
            accepted.append(f)
    return sorted(accepted, key=lambda f: f.start)


def pii_types_in(text: str, packs: Optional[Iterable[str]] = None) -> set[PIIType]:
    return {f.type for f in scan_text(text, packs=packs)}


def redact_text(text: str, types: Optional[Iterable[PIIType]] = None, placeholder: str = "[REDACTED:{type}]",
                packs: Optional[Iterable[str]] = None) -> tuple[str, list[PIIFinding]]:
    """Replace every finding with ``placeholder`` (``{type}`` is substituted)."""
    findings = scan_text(text, types, packs)
    out, pos = [], 0
    for f in findings:
        out.append(text[pos:f.start])
        out.append(placeholder.format(type=f.type.value.upper()))
        pos = f.end
    out.append(text[pos:])
    return "".join(out), findings
