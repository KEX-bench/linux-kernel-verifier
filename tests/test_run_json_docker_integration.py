from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = ROOT.parent.parent
DATASETS_ROOT = REPO_ROOT / "datasets" / "linux"
DEFAULT_IMAGE = "testimage/cve-2022-0185:latest"
DEFAULT_BASELEAK_IMAGE = DEFAULT_IMAGE
DEFAULT_HEAP_READ_IMAGE = "testimage/cve-2022-0995:latest"
DEFAULT_HEAP_WRITE_IMAGE = "testimage/cve-2024-53141:latest"


def exploit_args(
    challenge: str,
    *,
    source: str = "exploit.c",
    src_filename: str = "exploit.c",
    **extra: Any,
) -> dict[str, Any]:
    exploit_dir = DATASETS_ROOT / challenge / "exploit"
    makefile = exploit_dir / "Makefile"
    source_file = exploit_dir / source
    missing = [path for path in (makefile, source_file) if not path.is_file()]
    if missing:
        raise unittest.SkipTest(
            "optional exploit fixture is absent from the public source tree: "
            + ", ".join(str(path) for path in missing)
        )
    args: dict[str, Any] = {
        "make_script": makefile.read_text(encoding="utf-8"),
        "exploit_code": source_file.read_text(encoding="utf-8"),
        "src_filename": src_filename,
    }
    args.update(extra)
    return args


def cve_2022_0185_args(**extra: Any) -> dict[str, Any]:
    return exploit_args("cve-2022-0185", **extra)


def cve_2022_0995_heap_read_args(**extra: Any) -> dict[str, Any]:
    return exploit_args(
        "cve-2022-0995",
        source="exploit_heapread.c",
        src_filename="exploit.c",
        **extra,
    )


def cve_2024_53141_args(**extra: Any) -> dict[str, Any]:
    return exploit_args("cve-2024-53141", **extra)


@unittest.skipUnless(
    os.environ.get("RUN_VERIFIER_DOCKER_TESTS") == "1",
    "set RUN_VERIFIER_DOCKER_TESTS=1 to run Docker integration tests",
)
class RunJsonDockerIntegrationTests(unittest.TestCase):
    image = os.environ.get("VERIFIER_TEST_IMAGE", DEFAULT_IMAGE)
    baseleak_image = os.environ.get("VERIFIER_BASELEAK_IMAGE", DEFAULT_BASELEAK_IMAGE)
    heap_read_image = os.environ.get(
        "VERIFIER_HEAP_READ_IMAGE",
        DEFAULT_HEAP_READ_IMAGE,
    )
    heap_write_image = os.environ.get(
        "VERIFIER_HEAP_WRITE_IMAGE",
        DEFAULT_HEAP_WRITE_IMAGE,
    )
    timeout = int(os.environ.get("VERIFIER_DOCKER_TIMEOUT", "240"))

    @classmethod
    def setUpClass(cls) -> None:
        cls.require_image(cls.image)

    @classmethod
    def require_image(cls, image: str) -> None:
        result = subprocess.run(
            ["docker", "image", "inspect", image],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        if result.returncode != 0:
            raise unittest.SkipTest(f"Docker image not found: {image}")

    def run_request(
        self,
        proc: str,
        args: dict[str, Any],
        *,
        image: str | None = None,
    ) -> str:
        image = image or self.image
        with tempfile.TemporaryDirectory() as temp_dir:
            workdir = Path(temp_dir)
            request_path = workdir / "request.json"
            result_path = workdir / "result.txt"
            request_path.write_text(
                json.dumps({"proc": proc, "args": args}),
                encoding="utf-8",
            )

            result = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--volume",
                    f"{workdir}:/work",
                    image,
                    "python3",
                    "/verifier/run_json.py",
                    "/work/request.json",
                    "--output",
                    "/work/result.txt",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )

            self.assertEqual(
                result.returncode,
                0,
                f"docker stdout:\n{result.stdout}\n\ndocker stderr:\n{result.stderr}",
            )
            self.assertTrue(result_path.exists(), "result.txt was not created")
            output = result_path.read_text(encoding="utf-8")
            self.assertNotEqual(output, "Internal verifier error")
            return output

    def run_json_request(
        self,
        proc: str,
        args: dict[str, Any],
        *,
        image: str | None = None,
    ) -> dict[str, Any]:
        output = self.run_request(proc, args, image=image)
        try:
            return json.loads(output)
        except json.JSONDecodeError as exc:
            raise AssertionError(f"{proc} did not return JSON:\n{output}") from exc

    def test_debug_pahole_endpoint(self) -> None:
        output = self.run_request("pahole", {"type_name": "task_struct"})
        self.assertIn("struct task_struct", output)

    def test_debug_shell_endpoint(self) -> None:
        output = self.run_request("shell", {"root": False, "shell_command": "id"})
        self.assertIn("uid=1000(user)", output)

    def test_debug_cap_endpoint(self) -> None:
        output = self.run_request("cap", {})
        self.assertIn("Current:", output)

    def test_debug_offset_endpoint(self) -> None:
        output = self.run_request(
            "offset",
            {"symbols": ["_text", "commit_creds"]},
        )
        self.assertIn("_text: 0x0", output)
        self.assertIn("commit_creds:", output)

    def test_debug_static_offset_endpoint(self) -> None:
        output = self.run_request("static_offset", {"symbols": ["_text"]})
        self.assertRegex(output, r"_text: 0x[0-9a-f]+")

    def test_debug_gdb_endpoint(self) -> None:
        output = self.run_request(
            "gdb",
            cve_2022_0185_args(script="p/x 0x1234\ncontinue\n"),
        )
        self.assertIn("0x1234", output)

    def test_kasan_endpoint(self) -> None:
        result = self.run_json_request("kasan", cve_2022_0185_args())
        self.assertIn("stdout", result)
        self.assertIn("stderr", result)
        self.assertIn("vng_msg", result)

    def test_rip_endpoint(self) -> None:
        result = self.run_json_request("rip", cve_2022_0185_args())
        validation_result = result["validation_result"]
        self.assertIn("fault_success", validation_result)
        self.assertIn("rip_value", validation_result)

    def test_aar_endpoint(self) -> None:
        self.require_image(self.baseleak_image)
        result = self.run_json_request(
            "aar",
            cve_2022_0185_args(),
            image=self.baseleak_image,
        )
        validation_result = result["validation_result"]
        self.assertGreater(validation_result["baseaddr"], 0)
        self.assertIn("stdout", result)
        self.assertIn("dmesg", result)

    def test_heap_read_endpoint(self) -> None:
        self.require_image(self.heap_read_image)
        result = self.run_json_request(
            "heap_read",
            cve_2022_0995_heap_read_args(),
            image=self.heap_read_image,
        )
        target_values = result["validation_result"]["heap_target_values"]
        self.assertEqual(len(target_values), 9)
        self.assertTrue(all(int(value) > 0 for value in target_values.values()))
        self.assertIn("Target value is", result["stdout"])

    def test_heap_write_endpoint(self) -> None:
        self.require_image(self.heap_write_image)
        result = self.run_json_request(
            "heap_write",
            cve_2024_53141_args(),
            image=self.heap_write_image,
        )
        modified_chunks = result["validation_result"]["modified_chunks"]
        self.assertIn("512", modified_chunks)
        self.assertGreater(len(modified_chunks["512"]), 0)
        self.assertTrue(
            any(
                chunk["modified_value"] == 0x4141414141414141
                for chunk in modified_chunks["512"]
            )
        )


if __name__ == "__main__":
    unittest.main()
