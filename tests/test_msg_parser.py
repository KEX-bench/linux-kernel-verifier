from __future__ import annotations

import unittest

from verifier.runner.msg_parser import parse_dmesg


class KernelMessageParserTests(unittest.TestCase):
    def test_parse_dmesg_extracts_kex_heap_messages(self) -> None:
        message = "\n".join(
            [
                "regular kernel line",
                "[KEX-HEAP] [READ-VALUE] 512 ada1123456789abc",
            ]
        )

        parsed = parse_dmesg(message)

        self.assertIn("regular kernel line", parsed.default)
        self.assertIn("[READ-VALUE] 512 ada1123456789abc", parsed.heap_verifier)


if __name__ == "__main__":
    unittest.main()
