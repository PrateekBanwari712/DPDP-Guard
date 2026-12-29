import unittest

from app.pii_rules import detect_pii, is_valid_verhoeff


class VerhoeffTests(unittest.TestCase):
    def test_known_valid_and_invalid_values(self):
        self.assertTrue(is_valid_verhoeff("2363"))
        self.assertFalse(is_valid_verhoeff("2364"))
        self.assertFalse(is_valid_verhoeff("12A3"))


class DetectPiiTests(unittest.TestCase):
    def test_aadhaar_requires_valid_verhoeff_and_preserves_format(self):
        text = "ID 2000-0000-0009; random 123456789012"

        detections = detect_pii(text)

        self.assertEqual([item["type"] for item in detections], ["aadhaar"])
        result = detections[0]
        self.assertEqual(result["value"], "2000-0000-0009")
        self.assertEqual(text[result["start"]:result["end"]], result["value"])

    def test_aadhaar_rejects_long_formatted_digit_sequences(self):
        text = "Card 2345 6789 0123 4567"

        detections = detect_pii(text)

        self.assertFalse(any(item["type"] == "aadhaar" for item in detections))

    def test_aadhaar_rejects_checksum_valid_number_starting_with_one(self):
        text = "100000000004"

        detections = detect_pii(text)

        self.assertFalse(any(item["type"] == "aadhaar" for item in detections))

    def test_pan_matches_case_insensitively_with_source_offsets(self):
        text = "pan: abcpd1234f; invalid: abcdx1234f"

        detections = detect_pii(text)

        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0]["type"], "pan")
        self.assertEqual(detections[0]["value"], "abcpd1234f")
        self.assertEqual(text[detections[0]["start"]:detections[0]["end"]], "abcpd1234f")

    def test_mobile_matches_local_and_plus_91_formats(self):
        text = "98765-43210 and +91 98765 43210, 09876543210"

        detections = detect_pii(text)

        self.assertEqual([item["value"] for item in detections], [
            "98765-43210",
            "+91 98765 43210",
            "09876543210",
        ])

    def test_mobile_does_not_match_prefix_of_long_formatted_number(self):
        text = "9876 5432 1012"

        detections = detect_pii(text)

        self.assertFalse(any(item["type"] == "mobile" for item in detections))

    def test_upi_does_not_match_dotted_email_domains(self):
        text = "pay.user-1@okaxis and person@example.com"

        detections = detect_pii(text)

        self.assertEqual([(item["type"], item["value"]) for item in detections], [
            ("upi", "pay.user-1@okaxis"),
        ])

    def test_bank_account_requires_context_near_candidate(self):
        text = "account 123456789012 and unrelated 98765432"

        detections = detect_pii(text)

        bank_matches = [item for item in detections if item["type"] == "bank_account"]
        self.assertEqual([item["value"] for item in bank_matches], ["123456789012"])

    def test_bank_context_window_is_limited(self):
        text = "account " + ("x" * 41) + "123456789"

        detections = detect_pii(text)

        self.assertFalse(any(item["type"] == "bank_account" for item in detections))

    def test_bank_account_recognizes_common_context_abbreviations(self):
        for context in ("acct", "acc no", "b/a", "RTGS"):
            with self.subTest(context=context):
                detections = detect_pii(f"{context}: 123456789")
                self.assertTrue(any(item["type"] == "bank_account" for item in detections))

    def test_overlapping_aadhaar_and_bank_account_matches_are_retained(self):
        text = "a/c 200000000009"

        detections = detect_pii(text)

        self.assertEqual({item["type"] for item in detections}, {"aadhaar", "bank_account"})
        self.assertEqual({item["value"] for item in detections}, {"200000000009"})


if __name__ == "__main__":
    unittest.main()