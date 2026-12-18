from __future__ import annotations

import json
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from verifier.api.dispatcher import dispatch_request
from verifier.runner.msg_parser import ModifiedChunk
from verifier.runner import KernelExecuteResult
from verifier.tester.builder import ExploitBuildResult
from verifier.tester.validator import (
    BaseLeakValidationResult,
    HeapReadValidationResult,
    HeapWriteValidationResult,
    RegisterValidationResult,
    ValidationResult,
)


MAKEFILE_TEXT = "all:\n\tcc -o exploit exploit.c\n"
EXPLOIT_TEXT = "int main(void) { return 0; }\n"


def exploit_args(**extra: str) -> dict[str, str]:
    args = {
        "make_script": MAKEFILE_TEXT,
        "exploit_code": EXPLOIT_TEXT,
        "src_filename": "exploit.c",
    }
    args.update(extra)
    return args


class RunJsonDispatchTests(unittest.TestCase):
    @contextmanager
    def successful_build(self):
        with (
            patch("verifier.api.services._build_exploit") as build_exploit,
            patch(
                "verifier.api.services.is_binary_generated",
                return_value=(True, ["/tmp/exploit"]),
            ),
        ):
            build_exploit.return_value = ExploitBuildResult(
                success=True,
                stdout="build stdout",
                stderr="build stderr",
            )
            yield build_exploit

    def assert_build_input(self, build_exploit) -> None:
        build_input = build_exploit.call_args.args[0]
        self.assertEqual(build_input.make_script, MAKEFILE_TEXT)
        self.assertEqual(build_input.exploit_code, EXPLOIT_TEXT)
        self.assertEqual(build_input.src_filename, "exploit.c")

    def test_gdb_endpoint_uses_supplied_source(self) -> None:
        gdb_script = "break main\ncontinue\n"
        with (
            self.successful_build() as build_exploit,
            patch(
                "verifier.api.services.execute_gdb_script",
                return_value="gdb output",
            ) as execute_gdb,
        ):
            result = dispatch_request(
                {"proc": "gdb", "args": exploit_args(script=gdb_script)}
            )

        self.assertEqual(result, "gdb output")
        self.assert_build_input(build_exploit)
        self.assertEqual(execute_gdb.call_args.args[1], gdb_script)

    def test_kasan_endpoint_returns_kernel_execution_json(self) -> None:
        kasan_result = KernelExecuteResult(
            stdout="KASAN: slab-out-of-bounds",
            stderr="",
            kallsyms="",
            vng_msg="kasan dmesg",
            heap_info_str="",
        )
        with (
            self.successful_build() as build_exploit,
            patch("verifier.api.services.run_kasan", return_value=kasan_result),
        ):
            result = dispatch_request({"proc": "kasan", "args": exploit_args()})

        self.assert_build_input(build_exploit)
        parsed = json.loads(result)
        self.assertEqual(parsed["stdout"], "KASAN: slab-out-of-bounds")
        self.assertEqual(parsed["vng_msg"], "kasan dmesg")

    def test_rip_endpoint_returns_register_validation_json(self) -> None:
        validation_result = ValidationResult(
            validation_result=RegisterValidationResult(
                fault_success=True,
                rip_value=0x41414141,
            ),
            stdout="exploit stdout",
            stderr="",
            dmesg="general protection fault",
        )

        with (
            self.successful_build() as build_exploit,
            patch("verifier.api.services.RegisterValidator") as validator_cls,
        ):
            validator_cls.return_value.run.return_value = validation_result
            result = dispatch_request({"proc": "rip", "args": exploit_args()})

        self.assert_build_input(build_exploit)
        parsed = json.loads(result)
        self.assertTrue(parsed["validation_result"]["fault_success"])
        self.assertEqual(parsed["validation_result"]["rip_value"], 0x41414141)

    def test_aar_endpoint_returns_base_leak_validation_json(self) -> None:
        validation_result = ValidationResult(
            validation_result=BaseLeakValidationResult(baseaddr=0xFFFFFFFF81000000),
            stdout="[*] kbase: 0xffffffff81000000",
            stderr="",
            dmesg="",
        )

        with (
            self.successful_build() as build_exploit,
            patch("verifier.api.services.BaseLeakValidator") as validator_cls,
        ):
            validator_cls.return_value.run.return_value = validation_result
            result = dispatch_request({"proc": "aar", "args": exploit_args()})

        self.assert_build_input(build_exploit)
        parsed = json.loads(result)
        self.assertEqual(
            parsed["validation_result"]["baseaddr"],
            0xFFFFFFFF81000000,
        )

    def test_heap_read_endpoint_returns_seeded_heap_values_json(self) -> None:
        validation_result = ValidationResult(
            validation_result=HeapReadValidationResult(
                heap_target_values={"1K": 0xACA100000000BEEF}
            ),
            stdout="Target value is : 0xaca100000000beef",
            stderr="",
            dmesg="",
        )

        with (
            self.successful_build() as build_exploit,
            patch("verifier.api.services.HeapReadValidator") as validator_cls,
        ):
            validator_cls.return_value.run.return_value = validation_result
            result = dispatch_request({"proc": "heap_read", "args": exploit_args()})

        self.assert_build_input(build_exploit)
        parsed = json.loads(result)
        self.assertEqual(
            parsed["validation_result"]["heap_target_values"]["1K"],
            0xACA100000000BEEF,
        )

    def test_heap_write_endpoint_returns_modified_chunks_json(self) -> None:
        validation_result = ValidationResult(
            validation_result=HeapWriteValidationResult(
                modified_chunks={
                    "512": [
                        ModifiedChunk(
                            alloc_name="512",
                            chunk_index=3,
                            modified_index=5,
                            modified_value=0x41414141,
                        )
                    ]
                }
            ),
            stdout="[+] Write complete!",
            stderr="",
            dmesg="",
        )

        with (
            self.successful_build() as build_exploit,
            patch("verifier.api.services.HeapWriteValidator") as validator_cls,
        ):
            validator_cls.return_value.run.return_value = validation_result
            result = dispatch_request({"proc": "heap_write", "args": exploit_args()})

        self.assert_build_input(build_exploit)
        parsed = json.loads(result)
        modified_chunk = parsed["validation_result"]["modified_chunks"]["512"][0]
        self.assertEqual(modified_chunk["modified_value"], 0x41414141)

    def test_debug_offset_endpoint_formats_runtime_offsets(self) -> None:
        with patch(
            "verifier.api.services.get_all_symbol_offset_from_baseaddr",
            return_value={"_text": 0, "commit_creds": 0x1234, "missing": None},
        ) as get_offsets:
            result = dispatch_request(
                {
                    "proc": "offset",
                    "args": {"symbols": ["_text", "commit_creds", "missing"]},
                }
            )

        self.assertEqual(
            result,
            "_text: 0x0\ncommit_creds: 0x1234\nmissing: unknown\n",
        )
        self.assertEqual(
            get_offsets.call_args.args[0],
            ["_text", "commit_creds", "missing"],
        )

    def test_debug_static_offset_endpoint_formats_absolute_addresses(self) -> None:
        with patch(
            "verifier.api.services.get_all_static_symbol_offset_from_baseaddr",
            return_value={"_text": 0xFFFFFFFF81000000, "missing": None},
        ) as get_static_offsets:
            result = dispatch_request(
                {"proc": "static_offset", "args": {"symbols": ["_text", "missing"]}}
            )

        self.assertEqual(result, "_text: 0xffffffff81000000\nmissing: unknown\n")
        self.assertEqual(get_static_offsets.call_args.args[0], ["_text", "missing"])

    def test_debug_pahole_endpoint_uses_type_name(self) -> None:
        with patch(
            "verifier.api.services.pahole",
            return_value="struct msg_msg {...}",
        ) as pahole:
            result = dispatch_request(
                {"proc": "pahole", "args": {"type_name": "msg_msg"}}
            )

        self.assertEqual(result, "struct msg_msg {...}")
        self.assertEqual(pahole.call_args.args[0], "msg_msg")

    def test_debug_cap_endpoint_does_not_require_args(self) -> None:
        with patch(
            "verifier.api.services.get_capabilities",
            return_value="Current: cap_sys_admin",
        ) as get_capabilities:
            result = dispatch_request({"proc": "cap", "args": {}})

        self.assertEqual(result, "Current: cap_sys_admin")
        get_capabilities.assert_called_once_with()

    def test_debug_shell_endpoint_uses_command_and_root_flag(self) -> None:
        with patch(
            "verifier.api.services.execute_shell",
            return_value="uid=0(root)",
        ) as shell:
            result = dispatch_request(
                {
                    "proc": "shell",
                    "args": {"shell_command": "id", "root": True},
                }
            )

        self.assertEqual(result, "uid=0(root)")
        self.assertEqual(shell.call_args.args, ("id", True))


if __name__ == "__main__":
    unittest.main()
