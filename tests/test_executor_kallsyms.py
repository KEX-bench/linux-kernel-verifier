from __future__ import annotations

import os
import shlex
import tempfile
import unittest
from pathlib import Path

from verifier.runner.executor import KernelExecutor
from verifier.utils import is_binary_generated


KALLSYMS_TEXT = "ffffffff81000000 T _text\n"


class FakeProcess:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def sendline(self, content: str) -> None:
        self.lines.append(content)


class FakeExpecter:
    def __init__(self, process: FakeProcess) -> None:
        self.process = process
        self.patterns: list[str] = []

    def expect(self, pattern: str) -> None:
        self.patterns.append(pattern)
        target = Path(shlex.split(self.process.lines[-1])[2])
        target.write_text(KALLSYMS_TEXT, encoding="utf-8")


def write_elf(path: Path) -> bytes:
    data = b"\x7fELFsubmitted-binary"
    path.write_bytes(data)
    os.chmod(path, 0o755)
    return data


class ExecutorKallsymsTests(unittest.TestCase):
    def test_capture_kallsyms_does_not_overwrite_submitted_binary(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            workdir = Path(temp_dir)
            submitted_binary = workdir / "kallsyms"
            submitted_content = write_elf(submitted_binary)

            process = FakeProcess()
            expecter = FakeExpecter(process)
            captured = KernelExecutor(workdir)._capture_kallsyms(process, expecter)

            self.assertEqual(captured, KALLSYMS_TEXT)
            self.assertEqual(submitted_binary.read_bytes(), submitted_content)
            self.assertFalse((workdir / ".verifier").exists())
            self.assertEqual(expecter.patterns, ["virtme-ng:/verifier#"])

            parts = shlex.split(process.lines[0])
            self.assertEqual(parts[:2], ["cp", "/proc/kallsyms"])
            target = Path(parts[2])
            self.assertEqual(target.parent, workdir / ".verifier")
            self.assertRegex(target.name, r"^kallsyms_[0-9a-f]{32}$")

    def test_binary_scan_ignores_reserved_verifier_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            workdir = Path(temp_dir)
            write_elf(workdir / ".verifier")

            self.assertEqual(is_binary_generated(workdir), (False, []))

            exploit = workdir / "exploit"
            write_elf(exploit)

            self.assertEqual(is_binary_generated(workdir), (True, [str(exploit)]))


if __name__ == "__main__":
    unittest.main()
