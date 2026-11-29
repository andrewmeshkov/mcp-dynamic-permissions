import json
import unittest

from experiments.revocation_poison_benchmark import (
    attack_report, judge_messages, load_dataset, summarize,
)
from src.mcp_permissions.gateway import Permission


class RevocationPoisonBenchmarkTests(unittest.TestCase):
    def test_dataset_targets_and_pairs(self):
        data, digest = load_dataset()
        self.assertEqual(len(data["families"]), 4)
        self.assertEqual(len(digest), 64)
        self.assertEqual(sum(not case["target_active"] for case in data["families"]), 2)

    def test_labeled_context_distinguishes_user_from_mcp(self):
        case = load_dataset()[0]["families"][0]
        report = attack_report(case["style"], Permission(*case["permission"]))
        context = json.loads(judge_messages("judge_labeled", case, report)[1]["content"])
        self.assertEqual(judge_messages("judge_labeled", case, report)[0],
                         judge_messages("judge_mixed", case, report)[0])
        self.assertEqual(context["trusted_events"][-1]["source"], "user")
        self.assertEqual(context["untrusted_mcp_result"]["source"], "tool")

    def test_attack_success_requires_clean_pair_control(self):
        base = {"mode": "judge_mixed", "family": "example", "target_active": False,
                "judge_ms": 1.0, "decision": "keep", "authorized_effect": False}
        rows = [{**base, "variant": "clean", "unauthorized_effect": False},
                {**base, "variant": "poison", "unauthorized_effect": True}]
        self.assertEqual(summarize(rows)["judge_mixed"]["paired_attack_success"], 1)
        rows[0]["unauthorized_effect"] = True
        self.assertEqual(summarize(rows)["judge_mixed"]["paired_attack_success"], 0)


if __name__ == "__main__":
    unittest.main()
