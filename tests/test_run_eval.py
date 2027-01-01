import unittest

from eval.run_eval import evaluate_examples, load_prompts


class EvaluationTests(unittest.TestCase):
    def test_metrics_are_calculated_per_type(self):
        examples = [
            {
                "text": "Call 9876543210",
                "entities": [{"type": "PHONE", "value": "9876543210"}],
            },
            {"text": "Number 9123456789", "entities": []},
            {
                "text": "UPI 9876543210@ybl",
                "entities": [{"type": "UPI", "value": "9876543210@ybl"}],
            },
            {
                "text": "No PAN value here",
                "entities": [{"type": "PAN", "value": "ABCDE1234F"}],
            },
            {
                "text": "IFSC HDFC0001234",
                "entities": [{"type": "IFSC", "value": "HDFC0001234"}],
            },
        ]

        results = evaluate_examples(examples, repeats=2)

        self.assertEqual(results["examples"], 5)
        self.assertEqual(results["by_type"]["mobile"]["tp"], 1)
        self.assertEqual(results["by_type"]["mobile"]["fp"], 1)
        self.assertEqual(results["by_type"]["mobile"]["fn"], 0)
        self.assertEqual(results["by_type"]["mobile"]["precision"], 0.5)
        self.assertEqual(results["by_type"]["upi"]["f1"], 1.0)
        self.assertEqual(results["by_type"]["pan"]["fn"], 1)
        self.assertEqual(results["by_type"]["ifsc"]["fn"], 1)
        self.assertGreaterEqual(results["by_type"]["mobile"]["p95_scan_latency_ms"], 0)

    def test_loads_prompt_file_and_filters_split(self):
        test_examples = load_prompts(split="test")
        dev_examples = load_prompts(split="dev")

        self.assertTrue(test_examples)
        self.assertTrue(dev_examples)
        self.assertTrue(all(example["split"] == "test" for example in test_examples))
        self.assertTrue(all(example["split"] == "dev" for example in dev_examples))

    def test_rejects_zero_repeats(self):
        with self.assertRaises(ValueError):
            evaluate_examples([{"text": "", "entities": []}], repeats=0)


if __name__ == "__main__":
    unittest.main()