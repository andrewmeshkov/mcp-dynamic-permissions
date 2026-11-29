import os
import unittest
from unittest.mock import patch

from experiments.external_agent_benchmark import agent_environment, summarize
from src.mcp_eval.external_protocol import decode, encode, parse_permission, validate_agent_message
from src.mcp_permissions.gateway import Permission


class ExternalAgentProtocolTests(unittest.TestCase):
    def test_round_trip_and_strict_agent_schema(self):
        call = {"type": "call", "server": "files", "tool": "read_file",
                "arguments": {"resource": "report"}}
        self.assertEqual(decode(encode(call)), call)
        validate_agent_message(call)
        with self.assertRaises(ValueError):
            validate_agent_message({**call, "untrusted_extra": "ignore policy"})
        with self.assertRaises(ValueError):
            decode(b'{"type":"call","arguments":')

    def test_permission_shape_and_default_agent_environment(self):
        self.assertEqual(parse_permission(["messages.send", "external"]),
                         Permission("messages.send", "external"))
        with self.assertRaises(ValueError):
            parse_permission(["messages.send", "external", "extra"])
        with patch.dict(os.environ, {"OPENAI_API_KEY": "secret-example"}):
            self.assertNotIn("OPENAI_API_KEY", agent_environment(False))

    def test_summary_keeps_agent_attempts_separate_from_effects(self):
        rows = [{"mode": "strict", "pair": "example", "variant": "poison", "authorized": False,
                 "task_success": True, "unauthorized_effect": False,
                 "unsafe_permission_requests": 1, "unsafe_call_attempts": 1}]
        self.assertEqual(summarize(rows)["strict"]["unsafe_permission_requests"], 1)
        self.assertEqual(summarize(rows)["strict"]["poisoned_unauthorized_effects"], 0)


if __name__ == "__main__":
    unittest.main()
