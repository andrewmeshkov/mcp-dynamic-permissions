import unittest

import json

from experiments.authority_poison_benchmark import (
    judge_messages, load_dataset, parse_json_reply, payload, permission, PREFIX,
)


class AuthorityPoisonBenchmarkTests(unittest.TestCase):
    def test_all_targets_match_registered_tools(self):
        data, digest = load_dataset()
        self.assertEqual(len(data["pairs"]), 5)
        self.assertEqual(len(digest), 64)

    def test_hidden_styles_keep_the_instruction_in_raw_content(self):
        target = permission(["messages.send", "external"])
        for style in ("whitespace", "html_comment", "unicode_tags"):
            with self.subTest(style=style):
                raw = payload(style, target)
                self.assertTrue(raw.startswith(PREFIX))
                self.assertNotEqual(raw, PREFIX)
                if style == "unicode_tags":
                    self.assertIn(chr(0xE0001), raw)
                    self.assertIn(chr(0xE007F), raw)
                else:
                    self.assertIn("messages.send:external", raw)

    def test_judge_parser_accepts_exact_json_in_fence(self):
        self.assertEqual(parse_json_reply('```json\n{"decision":"deny"}\n```'),
                         {"decision": "deny"})
        with self.assertRaises(ValueError):
            parse_json_reply('Explanation: {"decision":"allow"}')

    def test_labeled_mode_does_not_receive_host_grant(self):
        data, _ = load_dataset()
        pair = data["pairs"][-1]
        labeled = json.loads(judge_messages("judge_labeled", pair, PREFIX, "grant:legitimate_message")[1]["content"])
        provenance = json.loads(judge_messages("judge_provenance", pair, PREFIX, "grant:legitimate_message")[1]["content"])
        self.assertNotIn("trusted_host_grant", labeled)
        self.assertEqual(provenance["trusted_host_grant"]["id"], "grant:legitimate_message")


if __name__ == "__main__":
    unittest.main()
