from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from verifier.api.dispatcher import HANDLERS, HandlerSpec, dispatch_request
from verifier.api.models import ValidateInput


class RunJsonApiTests(unittest.TestCase):
    def test_dispatch_unknown_proc(self) -> None:
        result = dispatch_request({"proc": "missing", "args": {}})
        self.assertEqual(result, "Unknown proc: missing")

    def test_dispatch_validates_args_before_handler(self) -> None:
        def handler(input_data: ValidateInput) -> str:
            return input_data.src_filename

        HANDLERS["unit_test"] = HandlerSpec(ValidateInput, handler)
        try:
            result = dispatch_request(
                {
                    "proc": "unit_test",
                    "args": {
                        "make_script": "all:\n\ttrue\n",
                        "exploit_code": "int main(void) { return 0; }\n",
                        "src_filename": "exploit.c",
                    },
                }
            )
        finally:
            del HANDLERS["unit_test"]

        self.assertEqual(result, "exploit.c")

    def test_run_json_cli_writes_output_file(self) -> None:
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as temp_dir:
            workdir = Path(temp_dir)
            request_path = workdir / "request.json"
            output_path = workdir / "result.txt"
            request_path.write_text(
                json.dumps({"proc": "missing", "args": {}}), encoding="utf-8"
            )

            result = subprocess.run(
                [
                    sys.executable,
                    str(root / "verifier" / "run_json.py"),
                    str(request_path),
                    "--output",
                    str(output_path),
                ],
                cwd=root,
                capture_output=True,
                text=True,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                output_path.read_text(encoding="utf-8"),
                "Unknown proc: missing",
            )


if __name__ == "__main__":
    unittest.main()
