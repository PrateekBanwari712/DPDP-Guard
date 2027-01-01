import json
import re
import unittest
from collections import Counter
from pathlib import Path

from app.pii_rules import detect_pii, is_valid_verhoeff


_CORPUS_PATH = Path(__file__).resolve().parents[1] / "data" / "hinglish_300.jsonl"
_TYPE_MAP = {
    "AADHAAR": "aadhaar",
    "PAN": "pan",
    "PHONE": "mobile",
    "UPI": "upi",
    "BANK_ACCOUNT": "bank_account",
}
_UNSUPPORTED_TYPES = {"IFSC"}
_AADHAAR_FORMAT = re.compile(r"[2-9][0-9]{3}(?:[ -]?[0-9]{4}){2}")
_PAN_FORMAT = re.compile(r"[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]")


def _annotation_is_valid_for_rules(entity):
    if entity["type"] == "AADHAAR":
        value = entity["value"]
        digits = value.replace(" ", "").replace("-", "")
        return bool(_AADHAAR_FORMAT.fullmatch(value)) and is_valid_verhoeff(digits)

    if entity["type"] == "PAN":
        return bool(_PAN_FORMAT.fullmatch(entity["value"].upper()))

    return entity["type"] in _TYPE_MAP


class HinglishCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with _CORPUS_PATH.open(encoding="utf-8") as corpus_file:
            cls.rows = [json.loads(line) for line in corpus_file if line.strip()]

    def test_jsonl_schema_and_ids(self):
        self.assertTrue(self.rows, "The Hinglish corpus must contain at least one row")
        ids = []

        for row in self.rows:
            self.assertTrue({"id", "split", "text", "entities"}.issubset(row))
            self.assertIsInstance(row["text"], str)
            self.assertIsInstance(row["entities"], list)
            ids.append(row["id"])

            for entity in row["entities"]:
                self.assertTrue({"type", "value"}.issubset(entity))

        self.assertEqual(len(ids), len(set(ids)), "Corpus ids must be unique")

    def test_supported_annotations_match_detector_policy(self):
        valid_annotation_count = 0

        for row in self.rows:
            with self.subTest(row_id=row["id"]):
                detections = detect_pii(row["text"])
                for detection in detections:
                    self.assertEqual(
                        row["text"][detection["start"]:detection["end"]],
                        detection["value"],
                    )

                predicted = Counter(
                    (item["type"], item["value"]) for item in detections
                )
                expected = Counter()

                for entity in row["entities"]:
                    if entity["type"] in _UNSUPPORTED_TYPES:
                        continue
                    self.assertIn(entity["type"], _TYPE_MAP)

                    key = (_TYPE_MAP[entity["type"]], entity["value"])
                    if _annotation_is_valid_for_rules(entity):
                        expected[key] += 1
                        valid_annotation_count += 1
                    else:
                        self.assertEqual(
                            predicted[key],
                            0,
                            f"Invalid {entity['type']} annotation was detected",
                        )

                self.assertEqual(predicted, expected)

        self.assertGreater(valid_annotation_count, 0)


if __name__ == "__main__":
    unittest.main()