# DPDP Guard

## Deterministic PII rules

The first detection layer is a standard-library Python module. Call
`app.pii_rules.detect_pii(text)` to get a list of matches shaped as
`{"type": ..., "start": ..., "end": ..., "value": ...}`. Offsets are
zero-based, half-open indices into the original text, and `value` preserves the
original formatting. Overlapping matches of different types are retained.

The rules detect Aadhaar candidates only when the 12 digits start with 2–9 and
pass the Verhoeff checksum; PAN candidates are normalized to uppercase and
validated against the PAN holder-category code; mobile numbers support
10-digit, `0`-prefixed, and `+91` forms; and UPI-like `handle@bank` tokens
exclude dotted email domains. Bank-account candidates contain 9–18 digits and
are emitted only when a nearby context such as `a/c`, `b/a`, `acc`, `account`,
`ifsc`, `neft`, `rtgs`, or `imps` appears within 40 characters. These
deterministic rules are an initial layer, not a complete PII classifier.

Run the unit and Hinglish corpus checks with `python -m unittest discover -s tests -v`.
The corpus test evaluates supported entity types; IFSC annotations are currently
out of scope for the detector.