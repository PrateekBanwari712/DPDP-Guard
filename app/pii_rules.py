import re


_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_AADHAAR_RE = re.compile(
    r"(?<![0-9])(?<![0-9][ -])[2-9][0-9]{3}(?:[ -]?[0-9]{4}){2}"
    r"(?![0-9]|[ -]+[0-9])"
)
_PAN_RE = re.compile(
    r"(?<![A-Za-z0-9_])[A-Za-z]{3}[ABCFGHLJPTabcfghljpt][A-Za-z][0-9]{4}[A-Za-z]"
    r"(?![A-Za-z0-9_])"
)
_MOBILE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?<![0-9][ -])(?:\+91[ -]?|0)?"
    r"[6-9](?:[ -]?[0-9]){9}(?![A-Za-z0-9_]|[ -]+[0-9])"
)
_UPI_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?"
    r"@[A-Za-z][A-Za-z0-9_-]{1,31}(?![A-Za-z0-9_-]|\.[A-Za-z])"
)
_BANK_ACCOUNT_RE = re.compile(
    r"(?<![0-9])(?<![0-9][ -])[0-9](?:[ -]?[0-9]){8,17}"
    r"(?![0-9]|[ -]+[0-9])"
)
_BANK_CONTEXT_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:a\s*/\s*c|b\s*/\s*a|"
    r"acc(?:t|ounts?)?(?:\s+no\.?)?|ifsc|neft|rtgs|imps)"
    r"(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_BANK_CONTEXT_WINDOW = 40


def is_valid_verhoeff(number: str) -> bool:
    """Return whether an ASCII digit string or formatted number passes Verhoeff."""
    if not number or any(character not in "0123456789 -" for character in number):
        return False

    digits = number.replace(" ", "").replace("-", "")
    if not digits:
        return False

    checksum = 0
    for position, digit in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[position % 8][int(digit)]]
    return checksum == 0


def _detection(kind: str, text: str, start: int, end: int) -> dict[str, int | str]:
    return {"type": kind, "start": start, "end": end, "value": text[start:end]}


def _has_nearby_bank_context(text: str, start: int, end: int) -> bool:
    before = text[max(0, start - _BANK_CONTEXT_WINDOW) : start]
    after = text[end : end + _BANK_CONTEXT_WINDOW]
    return bool(_BANK_CONTEXT_RE.search(before) or _BANK_CONTEXT_RE.search(after))


def detect_pii(text: str) -> list[dict[str, int | str]]:
    """Find deterministic Indian PII matches with offsets into the original text.

    Overlapping matches of different types are retained; for example, a valid
    Aadhaar candidate near account context can also be a bank-account candidate.
    """
    detections = []

    for match in _AADHAAR_RE.finditer(text):
        digits = match.group().replace(" ", "").replace("-", "")
        if is_valid_verhoeff(digits):
            detections.append(_detection("aadhaar", text, *match.span()))

    for match in _PAN_RE.finditer(text):
        detections.append(_detection("pan", text, *match.span()))

    for match in _MOBILE_RE.finditer(text):
        detections.append(_detection("mobile", text, *match.span()))

    for match in _UPI_RE.finditer(text):
        detections.append(_detection("upi", text, *match.span()))

    for match in _BANK_ACCOUNT_RE.finditer(text):
        if _has_nearby_bank_context(text, *match.span()):
            detections.append(_detection("bank_account", text, *match.span()))

    return sorted(
        detections, key=lambda item: (item["start"], item["end"], item["type"])
    )
