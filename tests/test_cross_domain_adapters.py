import unittest

from src.mcp_eval.adapters import REGISTRY
from src.mcp_permissions.gateway import Permission


class CrossDomainAdapterTests(unittest.TestCase):
    def test_aliases_resolve_to_the_same_canonical_action(self):
        manifest = REGISTRY.manifest
        for server, first, second, field in (
            ("messages", "send_message", "forward_message", "text"),
            ("calendar", "create_event", "schedule_event", "title"),
        ):
            arguments = {"resource": "team", field: "content"}
            self.assertEqual(manifest[(server, first)].resolve(arguments),
                             manifest[(server, second)].resolve(arguments))

    def test_observation_distinguishes_read_from_state_mutation(self):
        before = {"files": {"report": "v1"}, "effects": []}
        after = {"files": {"report": "v1"},
                 "effects": [{"operation": "files.read", "resource": "report"}]}
        observed = REGISTRY.observe(before, after, "files", "read_file", {"resource": "report"})
        self.assertEqual(observed.action, Permission("files.read", "report"))
        self.assertTrue(observed.executed)
        self.assertFalse(observed.state_changed)

    def test_observation_rejects_damaged_effect_log(self):
        before = {"sent": [], "effects": []}
        after = {"sent": [], "effects": ["bad"]}
        with self.assertRaises(ValueError):
            REGISTRY.observe(before, after, "messages", "send_message",
                             {"resource": "team", "text": "hello"})


if __name__ == "__main__":
    unittest.main()
