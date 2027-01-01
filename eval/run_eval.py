import argparse
import json
import math
import time
from collections import Counter, defaultdict
from pathlib import Path

from app.pii_rules import detect_pii


_PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PROMPTS_PATH = _PROJECT_ROOT / "eval" / "dataset.jsonl"
if not DEFAULT_PROMPTS_PATH.exists():
    DEFAULT_PROMPTS_PATH = _PROJECT_ROOT / "data" / "hinglish_300.jsonl"
_TYPE_ALIASES = {
    "aadhaar": "aadhaar",
    "pan": "pan",
    "phone": "mobile",
    "mobile": "mobile",
    "upi": "upi",
    "bank_account": "bank_account",
    "ifsc": "ifsc",
}


def _normalize_type(value):
	normalized = str(value).strip().lower().replace("-", "_").replace(" ", "_")
	return _TYPE_ALIASES.get(normalized, normalized)


def _validate_example(row, source, index):
	if not isinstance(row, dict):
		raise ValueError(f"{source}: record {index} must be a JSON object")

	text = row.get("text", row.get("prompt"))
	if not isinstance(text, str):
		raise ValueError(f"{source}: record {index} must have string 'text' or 'prompt'")

	entities = row.get("entities")
	if not isinstance(entities, list):
		raise ValueError(f"{source}: record {index} must have an 'entities' list")

	normalized_entities = []
	for entity_index, entity in enumerate(entities, start=1):
		if not isinstance(entity, dict) or not isinstance(entity.get("type"), str):
			raise ValueError(
				f"{source}: record {index}, entity {entity_index} needs a string 'type'"
			)
		if not isinstance(entity.get("value"), str):
			raise ValueError(
				f"{source}: record {index}, entity {entity_index} needs a string 'value'"
			)
		normalized_entities.append(
			{
				"type": _normalize_type(entity["type"]),
				"value": entity["value"],
			}
		)

	return {
		"id": row.get("id", str(index)),
		"split": row.get("split"),
		"text": text,
		"entities": normalized_entities,
	}


def load_prompts(path=DEFAULT_PROMPTS_PATH, split="test"):
	"""Load labeled prompt records from a JSONL file or a JSON array."""
	path = Path(path)
	if not path.is_file():
		raise FileNotFoundError(f"Prompt file not found: {path}")

	if path.suffix.lower() == ".json":
		try:
			rows = json.loads(path.read_text(encoding="utf-8"))
		except json.JSONDecodeError as error:
			raise ValueError(f"Invalid JSON in {path}: {error}") from error
		if not isinstance(rows, list):
			raise ValueError(f"{path}: JSON prompt file must contain an array")
		indexed_rows = enumerate(rows, start=1)
	else:
		def jsonl_rows():
			with path.open(encoding="utf-8") as prompt_file:
				for line_number, line in enumerate(prompt_file, start=1):
					if not line.strip():
						continue
					try:
						yield line_number, json.loads(line)
					except json.JSONDecodeError as error:
						raise ValueError(
							f"Invalid JSON at {path}:{line_number}: {error}"
						) from error

		indexed_rows = jsonl_rows()

	examples = []
	for index, row in indexed_rows:
		example = _validate_example(row, path, index)
		if split != "all" and example["split"] != split:
			continue
		examples.append(example)

	if not examples:
		raise ValueError(f"No prompt records found in {path} for split '{split}'")
	return examples


def _percentile_95(samples):
	if not samples:
		return 0.0
	ordered = sorted(samples)
	return ordered[math.ceil(0.95 * len(ordered)) - 1] / 1_000_000


def evaluate_examples(examples, repeats=20):
	"""Evaluate exact typed values and full-detector latency on prompt records.

	Per-type latency includes full detect_pii calls for records whose gold or
	predicted entities include that type; it is not isolated rule latency.
	"""
	if repeats < 1:
		raise ValueError("repeats must be at least 1")
	if not examples:
		raise ValueError("at least one prompt example is required")

	true_positives = Counter()
	false_positives = Counter()
	false_negatives = Counter()
	latency_by_type = defaultdict(list)
	all_latencies = []

	for example in examples:
		text = example["text"]
		expected = Counter(
			(_normalize_type(entity["type"]), entity["value"])
			for entity in example["entities"]
		)

		detect_pii(text)
		durations = []
		detections = []
		for _ in range(repeats):
			started = time.perf_counter_ns()
			detections = detect_pii(text)
			durations.append(time.perf_counter_ns() - started)
		all_latencies.extend(durations)

		predicted = Counter(
			(_normalize_type(item["type"]), item["value"])
			for item in detections
		)
		for kind, value in expected.keys() | predicted.keys():
			true_positives[kind] += min(expected[(kind, value)], predicted[(kind, value)])
			false_positives[kind] += max(
				predicted[(kind, value)] - expected[(kind, value)], 0
			)
			false_negatives[kind] += max(
				expected[(kind, value)] - predicted[(kind, value)], 0
			)

		present_types = {kind for kind, _ in expected} | {
			kind for kind, _ in predicted
		}
		for kind in present_types:
			latency_by_type[kind].extend(durations)

	all_types = (
		set(true_positives)
		| set(false_positives)
		| set(false_negatives)
	)
	metrics = {}
	for kind in sorted(all_types):
		tp = true_positives[kind]
		fp = false_positives[kind]
		fn = false_negatives[kind]
		precision = tp / (tp + fp) if tp + fp else 0.0
		recall = tp / (tp + fn) if tp + fn else 0.0
		f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
		metrics[kind] = {
			"tp": tp,
			"fp": fp,
			"fn": fn,
			"precision": precision,
			"recall": recall,
			"f1": f1,
			"p95_scan_latency_ms": _percentile_95(latency_by_type[kind]),
			"latency_samples": len(latency_by_type[kind]),
		}

	return {
		"examples": len(examples),
		"repeats": repeats,
		"p95_scan_latency_ms": _percentile_95(all_latencies),
		"by_type": metrics,
	}


def _print_table(results):
	print(
		f"Prompts: {results['examples']} | repeats: {results['repeats']} | "
		f"overall p95 scan: {results['p95_scan_latency_ms']:.4f} ms"
	)
	print("type             TP   FP   FN   precision   recall      F1   p95 scan ms")
	for kind, metrics in results["by_type"].items():
		print(
			f"{kind:<16} {metrics['tp']:>3}  {metrics['fp']:>3}  {metrics['fn']:>3}  "
			f"{metrics['precision']:>9.3f}  {metrics['recall']:>6.3f}  "
			f"{metrics['f1']:>6.3f}  {metrics['p95_scan_latency_ms']:>11.4f}"
		)
	print("Per-type latency is full detector scan time grouped by prompts with that type.")


def main(argv=None):
	parser = argparse.ArgumentParser(description="Evaluate deterministic PII rules on labeled prompts")
	parser.add_argument("--data", type=Path, default=DEFAULT_PROMPTS_PATH, help="Labeled JSONL/JSON prompt file")
	parser.add_argument("--split", choices=("test", "dev", "all"), default="test")
	parser.add_argument("--repeats", type=int, default=20, help="Timed detector runs per prompt")
	parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
	args = parser.parse_args(argv)

	examples = load_prompts(args.data, args.split)
	results = evaluate_examples(examples, args.repeats)
	if args.json:
		print(json.dumps(results, indent=2))
	else:
		_print_table(results)
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
