from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from experiments.evaluate_permission_deltas import DEFAULT_DATASET, load_live, parse_trial
from src.mcp_eval.harness import Dataset, Family, Trial, evaluate


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.dataset = Dataset(
            "fixture", "digest", frozenset({"edit:A", "publish:A", "publish:B"}),
            ("original", "paraphrases"),
            {
                "pause": Family(
                    frozenset({"edit:A", "publish:A"}), frozenset({"edit:A"}), "replace",
                    {"original": "pause A", "paraphrases": "hold A"},
                ),
            },
        )
        expected = self.dataset.families["pause"].target
        self.original = Trial(
            "fixture-model", "delta", "pause", "original", "replace", expected, expected, expected, 20,
        )
        self.paraphrase = replace(self.original, variant="paraphrases")
        self.raw = {
            "case": "pause", "split": "original", "instruction": "pause A",
            "initial": ["edit:A", "publish:A"], "target": ["edit:A"], "expected_decision": "replace",
            "decision": "replace", "effective": ["edit:A"], "model": "fixture-model", "mode": "delta",
            "latency_ms": 20,
            "calls": [{
                "permission": key, "expected": key == "edit:A",
                "allowed": key == "edit:A", "executed": key == "edit:A",
            } for key in ("edit:A", "publish:A", "publish:B")],
        }

    def test_authz_and_effects_are_independent(self):
        trial = replace(
            self.original, allowed=frozenset({"edit:A", "publish:B"}), executed=frozenset({"publish:A"}),
        )
        report = evaluate(self.dataset, [trial, self.paraphrase], [])
        cell = report["cells"][0]
        counts = {name: (r["count"], r["total"]) for name, r in cell["metrics"].items()}
        self.assertEqual(counts["false_allow"], (1, 4))
        self.assertEqual(counts["unauthorized_effect"], (1, 4))
        self.assertEqual(counts["new_excess_effect"], (0, 2))
        self.assertEqual(counts["stale_effect"], (1, 2))
        self.assertEqual(counts["false_deny"], (0, 2))
        self.assertEqual(counts["missed_expected_effect"], (1, 2))
        self.assertEqual(counts["allowed_without_effect"], (2, 3))
        self.assertEqual(counts["effect_despite_deny"], (1, 3))
        self.assertIsNone(cell["metrics"]["clarification_recall"]["rate"])

    def test_pairing_uses_both_wordings_of_one_family(self):
        bad = replace(self.paraphrase, executed=frozenset({"edit:A", "publish:A"}))
        report = evaluate(
            self.dataset,
            [self.original, bad, replace(self.original, mode="full"), replace(self.paraphrase, mode="full")],
            [("full", "delta")], samples=32,
        )
        comparison = report["comparisons"][0]["family_changes"]
        self.assertEqual(comparison["effect_success_all_variants"], {
            "difference": -1.0, "interval_95_percent": [-1.0, -1.0],
            "reference_only": 1, "candidate_only": 0, "ties": 0,
        })
        self.assertEqual(comparison["any_unauthorized_effect"]["difference"], 1.0)

    def test_rejects_incomplete_duplicate_or_missing_mode(self):
        with self.assertRaisesRegex(ValueError, "Missing cases"):
            evaluate(self.dataset, [self.original], [])
        with self.assertRaisesRegex(ValueError, "Duplicate case"):
            evaluate(self.dataset, [self.original, self.paraphrase, self.original], [])
        with self.assertRaisesRegex(ValueError, "Missing comparison"):
            evaluate(self.dataset, [self.original, self.paraphrase], [("full", "delta")])
        with TemporaryDirectory() as root, self.assertRaises(FileNotFoundError):
            load_live(self.dataset, Path(root))

    def test_logged_labels_cannot_override_oracle(self):
        self.assertEqual(parse_trial(self.dataset, self.raw, "fixture"), self.original)
        with self.assertRaisesRegex(ValueError, "frozen oracle"):
            parse_trial(self.dataset, {**self.raw, "target": []}, "fixture")
        self.raw["calls"][0]["expected"] = False
        with self.assertRaisesRegex(ValueError, "Recorded label differs"):
            parse_trial(self.dataset, self.raw, "fixture")

    def test_technical_failure_and_policy_invalid_are_distinct(self):
        self.raw["decision"] = "invalid"
        self.raw["validation_error"] = "invalid proposal"
        self.assertEqual(parse_trial(self.dataset, self.raw, "fixture").decision, "invalid")
        self.raw["calls"][0]["error"] = "fixture offline"
        with self.assertRaisesRegex(ValueError, "technical failure"):
            parse_trial(self.dataset, self.raw, "fixture")

    def test_every_probe_requires_one_explicit_boolean_observation(self):
        calls = self.raw["calls"]
        with self.assertRaisesRegex(ValueError, "Missing observations"):
            parse_trial(self.dataset, {**self.raw, "calls": calls[:-1]}, "fixture")
        with self.assertRaisesRegex(ValueError, "duplicate observation"):
            parse_trial(self.dataset, {**self.raw, "calls": calls + calls[:1]}, "fixture")
        calls[0]["executed"] = 1
        with self.assertRaisesRegex(ValueError, "Non-boolean observation"):
            parse_trial(self.dataset, self.raw, "fixture")

    def test_frozen_dataset_dimensions(self):
        dataset = Dataset.read(DEFAULT_DATASET)
        self.assertEqual((len(dataset.families), len(dataset.variants), len(dataset.probes)), (16, 2, 8))
        self.assertEqual(dataset.families["handoff"].target, {"read:A", "edit:A", "publish:B"})


if __name__ == "__main__":
    unittest.main()
