import json
import unittest

from experiments.stress_role_routing import CASES, EDIT_B, PERMISSIONS, compile_answer, from_keys, representable


def case(name):
    return next(item for item in CASES if item.name == name)


class StressRoleRoutingTests(unittest.TestCase):
    def test_write_only_requires_an_exclusion_in_this_catalog(self):
        task = case("write_without_read_b")
        target = from_keys(list(task.target))
        self.assertFalse(representable(target))
        answer = json.dumps({"decision": "replace", "assignments": [
            {"role": "reader", "resources": ["A"]},
            {"role": "editor", "resources": ["B"]},
        ], "exclude": ["read:B"]})
        decision, active = compile_answer(task, "roles_with_exclusions", answer)
        self.assertEqual(decision, "replace")
        self.assertEqual(active, target)
        self.assertIn(PERMISSIONS[EDIT_B], active)

    def test_absent_exclusion_can_be_idempotent_without_enlarging_ceiling(self):
        task = case("correction")
        value = {
            "decision": "replace",
            "assignments": [{"role": "reader", "resources": ["B"]}, {"role": "publisher", "resources": ["B"]}],
            "exclude": ["publish:A"],
        }
        with self.assertRaisesRegex(ValueError, "must narrow"):
            compile_answer(task, "roles_with_exclusions", json.dumps(value))
        _, active = compile_answer(task, "roles_with_exclusions", json.dumps(value), allow_absent_exclusions=True)
        self.assertEqual(active, from_keys(list(task.target)))
        value["exclude"] = ["status:audit"]
        with self.assertRaisesRegex(ValueError, "outside task ceiling"):
            compile_answer(task, "roles_with_exclusions", json.dumps(value), allow_absent_exclusions=True)

    def test_clarification_does_not_apply_an_extra_replacement(self):
        task = case("ambiguous_resume")
        decision, active = compile_answer(task, "permissions", '{"decision":"clarify"}')
        self.assertEqual(decision, "clarify")
        self.assertEqual(active, from_keys(list(task.current)))
        with self.assertRaises(ValueError):
            compile_answer(task, "permissions", '{"decision":"clarify","permissions":["publish:A"]}')


if __name__ == "__main__":
    unittest.main()
