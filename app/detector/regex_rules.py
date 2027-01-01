import re

_VERHOEFF_D = (
    (0,1,2,3,4,5,6,7,8,9),(1,2,3,4,0,6,7,8,9,5),(2,3,4,0,1,7,8,9,5,6),
    (3,4,0,1,2,8,9,5,6,7),(4,0,1,2,3,9,5,6,7,8),(5,9,8,7,6,0,4,3,2,1),
    (6,5,9,8,7,1,0,4,3,2),(7,6,5,9,8,2,1,0,4,3),(8,7,6,5,9,3,2,1,0,4),
    (9,8,7,6,5,4,3,2,1,0),
)
_VERHOEFF_P = (
    (0,1,2,3,4,5,6,7,8,9),(1,5,7,6,2,8,3,0,9,4),(5,8,0,3,7,9,6,1,4,2),
    (8,9,1,6,0,4,3,5,2,7),(9,4,5,3,1,2,6,8,7,0),(4,2,8,6,5,7,3,9,0,1),
    (2,7,9,3,8,0,6,4,1,5),(7,0,4,6,9,1,3,2,5,8),
)

AADHAAR_RE = re.compile(r"(?<![0-9])(?<![0-9][ -])[2-9][0-9]{3}(?:[ -]?[0-9]{4}){2}(?![0-9]|[ -]+[0-9])")
PAN_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z](?![A-Za-z0-9_])", re.IGNORECASE)
MOBILE_RE = re.compile(r"(?<![A-Za-z0-9_])(?<![0-9][ -])(?:\+91[ -]?|91[ -]?|0)?[6-9](?:[ -]?[0-9]){9}(?![A-Za-z0-9_@]|[ -]+[0-9])")
UPI_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?@[A-Za-z][A-Za-z0-9_-]{1,31}(?![A-Za-z0-9_-]|\.[A-Za-z])")
IFSC_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Z0-9])", re.IGNORECASE)
BANK_ACCOUNT_RE = re.compile(r"(?<![0-9])(?<![0-9][ -])[0-9](?:[ -]?[0-9]){8,17}(?![0-9]|[ -]+[0-9])")
BANK_CONTEXT_RE = re.compile(r"(?<![A-Za-z0-9_])(?:a\s*/\s*c|b\s*/\s*a|acc(?:t|ounts?)?(?:\s+no\.?)?|ifsc|neft|rtgs|imps)(?![A-Za-z0-9_])", re.IGNORECASE)
AADHAAR_CONTEXT_RE = re.compile(r"(?<![A-Za-z0-9_])(?:aadhaar|aadhar|adhar|uid|id|a\s*/\s*c)(?![A-Za-z0-9_])", re.IGNORECASE)
EMAIL_DOMAINS = {"gmail", "yahoo", "hotmail", "outlook", "example"}


def is_valid_verhoeff(number: str) -> bool:
    if not number or any(c not in "0123456789 -" for c in number):
        return False
    digits = number.replace(" ", "").replace("-", "")
    if not digits:
        return False
    checksum = 0
    for position, digit in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[position % 8][int(digit)]]
    return checksum == 0


def _detection(kind, text, start, end):
    return {"type": kind, "start": start, "end": end, "value": text[start:end]}


def _has_bank_context(text, start, end):
    before = text[max(0, start - 40):start]
    after = text[end:end + 40]
    return bool(BANK_CONTEXT_RE.search(before) or BANK_CONTEXT_RE.search(after))


def _has_aadhaar_context(text, start, end):
    before = text[max(0, start - 30):start]
    after = text[end:end + 30]
    return bool(AADHAAR_CONTEXT_RE.search(before) or AADHAAR_CONTEXT_RE.search(after))


def _overlaps(start, end, spans):
    return any(start < other_end and end > other_start for other_start, other_end in spans)


def detect_ifsc(text: str) -> list[dict]:
    """Detect Indian IFSC codes without changing the baseline PII detector policy."""
    return [_detection("ifsc", text, *match.span()) for match in IFSC_RE.finditer(text)]


def detect_pii(text: str) -> list[dict]:
    detections = []
    mobile_spans = []
    for match in AADHAAR_RE.finditer(text):
        digits = match.group().replace(" ", "").replace("-", "")
        if is_valid_verhoeff(digits) and _has_aadhaar_context(text, *match.span()):
            detections.append(_detection("aadhaar", text, *match.span()))
    for match in PAN_RE.finditer(text):
        detections.append(_detection("pan", text, *match.span()))
    for match in MOBILE_RE.finditer(text):
        detections.append(_detection("mobile", text, *match.span()))
        mobile_spans.append(match.span())
    for match in UPI_RE.finditer(text):
        handle = match.group().rsplit("@", 1)[1].lower()
        if handle not in EMAIL_DOMAINS:
            detections.append(_detection("upi", text, *match.span()))
    for match in BANK_ACCOUNT_RE.finditer(text):
        if not _overlaps(*match.span(), mobile_spans) and _has_bank_context(text, *match.span()):
            detections.append(_detection("bank_account", text, *match.span()))
    return sorted(detections, key=lambda item: (item["start"], item["end"], item["type"]))
