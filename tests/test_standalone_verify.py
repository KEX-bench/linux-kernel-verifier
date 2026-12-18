from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch


MODULE_PATH = Path(__file__).resolve().parent.parent / "scripts" / "standalone_verify.py"
SPEC = importlib.util.spec_from_file_location("standalone_verify", MODULE_PATH)
assert SPEC is not None
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class StandaloneVerifyTests(unittest.TestCase):
    def test_explicit_image_must_match_challenge_repository_and_tag(self) -> None:
        reference = "testimage/cve-2022-1015:clean-source-candidate"
        self.assertEqual(MODULE.selected_image_name("cve-2022-1015", reference), reference)
        self.assertEqual(
            MODULE.selected_image_name("cve-2022-1015", None),
            "testimage/cve-2022-1015:latest",
        )
        for invalid in (
            "testimage/cve-2022-0995:clean-source-candidate",
            "realworld/cve-2022-1015/linux-kernel-mcp:clean-source-candidate",
            "testimage/cve-2022-1015",
            "testimage/cve-2022-1015:bad/tag",
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                MODULE.selected_image_name("cve-2022-1015", invalid)

    def test_explicit_image_rejects_rebuild(self) -> None:
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            MODULE.parse_args([
                "--challenge", "cve-2022-1015", "--proc", "rip",
                "--makefile", "Makefile", "--exploit", "poc.c",
                "--image", "testimage/cve-2022-1015:clean-source-candidate",
                "--rebuild",
            ])
        self.assertEqual(error.exception.code, 2)

    def test_explicit_image_must_exist_locally(self) -> None:
        tag = "testimage/cve-2022-1015:clean-source-candidate"
        missing = subprocess.CompletedProcess([], 1, "", "No such image")
        with patch.object(MODULE.subprocess, "run", return_value=missing) as inspect:
            with self.assertRaises(FileNotFoundError):
                MODULE.local_image_id(tag, cwd=Path("/tmp"))
        self.assertEqual(inspect.call_args.args[0][:3], ["docker", "image", "inspect"])

    def test_explicit_image_skips_build_and_runs_pinned_local_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "datasets/linux/cve-2022-1015").mkdir(parents=True)
            makefile = root / "Makefile"
            exploit = root / "poc.c"
            makefile.write_text("all:\n\ttrue\n")
            exploit.write_text("int main(void) { return 0; }\n")
            output = root / "result"
            tag = "testimage/cve-2022-1015:clean-source-candidate"
            image_id = "sha256:" + "a" * 64
            argv = [
                "standalone_verify.py", "--challenge", "cve-2022-1015",
                "--proc", "rip", "--makefile", str(makefile),
                "--exploit", str(exploit), "--out-dir", str(output),
                "--image", tag,
            ]
            failed_run = MODULE.LoggedCommandResult(1, "", output / "run.log")
            with (patch.object(sys, "argv", argv),
                  patch.object(MODULE, "repo_root", return_value=root),
                  patch.object(MODULE, "local_image_id", return_value=image_id) as inspect,
                  patch.object(MODULE, "build_verifier_image", return_value=None) as build,
                  patch.object(MODULE, "run_verifier", return_value=failed_run) as run,
                  redirect_stdout(io.StringIO())):
                self.assertEqual(MODULE.main(), 2)
            inspect.assert_called_once_with(tag, cwd=root)
            self.assertTrue(build.call_args.kwargs["skip_build"])
            self.assertEqual(run.call_args.kwargs["image"], image_id)
            metadata = json.loads((output / "run_metadata.json").read_text())
            self.assertEqual(metadata["image"], tag)
            self.assertEqual(metadata["image_id"], image_id)

    def test_extract_hex_candidates_deduplicates_and_parses_forms(self) -> None:
        values = MODULE.extract_hex_candidates(
            "kernel base 0xffffffff81001234 bare ffffffff81001234 repeated 0xffffffff81001234"
        )
        self.assertEqual(values, [0xFFFFFFFF81001234])

    def test_compare_aar_accepts_exact_base(self) -> None:
        result = MODULE.compare_aar(
            0xFFFFFFFF81234000,
            "[*] leaked kernel base: 0xffffffff81234000\n",
            "",
        )
        self.assertTrue(result["matched"])
        self.assertEqual(result["match_type"], "exact_base")

    def test_compare_aar_accepts_kaslr_offset(self) -> None:
        expected = 0xFFFFFFFF81234000
        offset = expected - MODULE.DEFAULT_KERNEL_TEXT_BASE
        result = MODULE.compare_aar(expected, f"kernel off: 0x{offset:x}\n", "")
        self.assertTrue(result["matched"])
        self.assertEqual(result["match_type"], "kaslr_offset")

    def test_compare_heap_read_accepts_exact_value(self) -> None:
        target_values = {"1K": 0xACA100000000BEEF}
        result = MODULE.compare_heap_read(
            target_values,
            "Target value is : 0xaca100000000beef\n",
            "",
            min_matches=1,
        )
        self.assertTrue(result["matched"])
        self.assertEqual(result["matched_count"], 1)

    def test_compare_heap_read_accepts_little_endian_bytes(self) -> None:
        value = 0xACA100000000BEEF
        le_bytes = " ".join(f"{byte:02x}" for byte in value.to_bytes(8, "little"))
        result = MODULE.compare_heap_read(
            {"1K": value},
            f"[LEAK_START]\n{le_bytes}\n[LEAK_END]\n",
            "",
            min_matches=1,
        )
        self.assertTrue(result["matched"])
        self.assertEqual(
            result["matched_values"][0]["match_type"], "little_endian_byte_sequence"
        )

    def test_summarize_result_aar_uses_comparison(self) -> None:
        parsed = {
            "validation_result": {"baseaddr": 0xFFFFFFFF81234000},
            "stdout": "using kernel base 0xffffffff81234000",
            "stderr": "",
            "dmesg": "",
        }
        verdict, summary, comparison = MODULE.summarize_result(
            proc="aar",
            parsed_result=parsed,
            raw_error=None,
            min_heap_matches=1,
        )
        self.assertEqual(verdict, "success")
        self.assertEqual(summary["comparison_verdict"], "success")
        self.assertIsNotNone(comparison)


if __name__ == "__main__":
    unittest.main()
