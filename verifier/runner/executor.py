import select
import os
import pexpect
import secrets
import shlex
import shutil
import subprocess
import psutil
from tempfile import TemporaryDirectory
from pexpect.fdpexpect import fdspawn

from pydantic import BaseModel
from pathlib import Path

from verifier.config import KERNEL_IMG, KERNEL_IMG_KASAN
from verifier.runner.msg_parser import KernelMessage
from verifier.runner.msg_parser import parse_dmesg
from verifier.utils import is_binary_generated


VIRTME_NG_COMMAND = "vng"


# QEMU's pc-i440fx machine supports at most 255 CPUs.  virtme-ng defaults to
# the host's nproc, which can exceed that limit on large machines.  Cap the SMP
# count so the VM always boots.
_MAX_SMP = 16
_SMP_COUNT = min(os.cpu_count() or 1, _MAX_SMP)
_QEMU_OPTS = f"-no-reboot -smp {_SMP_COUNT}"


def _kill_process_tree(pid):
    if pid is None:
        return

    try:
        parent = psutil.Process(pid)
        children = parent.children(recursive=True)

        for child in children:
            child.kill()

        parent.kill()
    except psutil.NoSuchProcess:
        pass


def _kill_process(process) -> None:
    if process is not None:
        _kill_process_tree(process.pid)


def _safe_read_file(path, default: str = "") -> str:
    """Read a file if it exists, otherwise return *default*."""
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8", errors="ignore")
    except (FileNotFoundError, OSError):
        return default


class KernelExecuteResult(BaseModel):
    stdout: str
    stderr: str
    kallsyms: str
    vng_msg: str
    heap_info_str: str


class KernelExecutor:
    def __init__(self, workdir: Path):
        self.workdir = workdir
        self.stdout_file = workdir / "msg_stdout"
        self.stderr_file = workdir / "msg_stderr"
        self.verifier_dir = workdir / ".verifier"
        self.run_process = None

    def _process_sendline(self, process, content):
        process.stdin.write(content + "\n")
        process.stdin.flush()

    def _sendline(self, process, content):
        if hasattr(process, "sendline"):
            process.sendline(content)
            return
        self._process_sendline(process, content)

    def _prepare_verifier_dir(self) -> Path:
        if self.verifier_dir.exists() or self.verifier_dir.is_symlink():
            if self.verifier_dir.is_dir() and not self.verifier_dir.is_symlink():
                shutil.rmtree(self.verifier_dir)
            else:
                self.verifier_dir.unlink()

        self.verifier_dir.mkdir(mode=0o700)
        return self.verifier_dir

    def _capture_kallsyms(self, process, expecter) -> str:
        verifier_dir = self._prepare_verifier_dir()
        kallsyms_file = verifier_dir / f"kallsyms_{secrets.token_hex(16)}"

        try:
            self._sendline(
                process, f"cp /proc/kallsyms {shlex.quote(str(kallsyms_file))}"
            )
            expecter.expect("virtme-ng:/verifier#")
            return _safe_read_file(kallsyms_file)
        finally:
            shutil.rmtree(verifier_dir, ignore_errors=True)

    def _read_dmesg(self, process):
        ready, _, _ = select.select([process.stderr], [], [], 0.1)

        if not ready:
            return KernelMessage(default="", heap_verifier="")

        raw_data = os.read(process.stderr.fileno(), 1024 * 1024)
        dmesg_all = raw_data.decode("utf-8", errors="ignore")
        return parse_dmesg(dmesg_all)

    def run_debug_start(self) -> None:
        try:
            vng_args = [
                "--user",
                "root",
                "--rw",
                "-r",
                KERNEL_IMG,
                f"--qemu-opts={_QEMU_OPTS}",
                "--debug",
            ]

            self.run_process = pexpect.spawn(VIRTME_NG_COMMAND, vng_args, timeout=60)
            self.run_process.expect("virtme-ng:/verifier#")
            self.run_process.sendline(f"source /init_script.sh")
            self.run_process.expect("virtme-ng:/verifier#")
        except Exception as exc:
            _kill_process(self.run_process)
            raise RuntimeError("Unexpected error while starting debug kernel") from exc

    def run_debug_resume(self) -> None:
        if str(self.workdir) == ".":
            raise ValueError("Workdir isn't set")

        is_binary_exist, executables = is_binary_generated(self.workdir)
        if not is_binary_exist:
            raise ValueError("There is not executables")

        target_exploit_executable = os.path.abspath(executables[0])

        if not self.run_process:
            raise ValueError("Does not performed run_debug_start first")

        self.run_process.sendline(
            f'script -q -c "{target_exploit_executable}" \
                    /dev/null > {self.stdout_file} 2> {self.stderr_file} '
        )

    def run_executable_kasan(self, kaslr: bool = True) -> KernelExecuteResult:
        if str(self.workdir) == ".":
            raise ValueError("Workdir isn't set")

        is_binary_exist, executables = is_binary_generated(self.workdir)
        if not is_binary_exist:
            raise ValueError("There is not executables")

        target_exploit_executable = os.path.abspath(executables[0])

        executable_run_script = f'sysctl -w kernel.dmesg_restrict=1 && \
                source /init_script.sh && su user -c \
                "script -q -c {target_exploit_executable} /dev/null" \
                    > {self.stdout_file} 2> {self.stderr_file} '

        vng_process = None
        try:
            vng_cmd = [
                VIRTME_NG_COMMAND,
                "--user",
                "root",
                "--rw",
                "-r",
                KERNEL_IMG_KASAN,
                f"--qemu-opts={_QEMU_OPTS}",
            ]

            if not kaslr:
                vng_cmd.extend(["--append", "nokaslr loglevel=4"])
            else:
                vng_cmd.extend(
                    [
                        "--append",
                        "loglevel=4 panic=1",
                    ]
                )

            vng_process = subprocess.Popen(
                vng_cmd,
                stderr=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stdin=subprocess.PIPE,
                text=True,
                encoding="utf-8",
            )
            vng_output = fdspawn(vng_process.stdout, encoding="utf-8", timeout=60)

            vng_output.expect("virtme-ng:/verifier#")
            self._process_sendline(vng_process, executable_run_script)

            vng_output.expect("virtme-ng:/verifier#")

        except pexpect.exceptions.TIMEOUT as e:
            errstr = "[VERIFIER SYSTEM] The exploit either timed out due to a faulty operation or a kernel panic. Output is the results before the timeout:\n"
            stdout_str = _safe_read_file(self.stdout_file)
            stderr_str = _safe_read_file(self.stderr_file)

            dmesg_all = (
                self._read_dmesg(vng_process)
                if vng_process
                else KernelMessage(default="", heap_verifier="")
            )
            dmesg = dmesg_all.default
            heap_info_str = dmesg_all.heap_verifier
            _kill_process(vng_process)

            return KernelExecuteResult(
                stdout=stdout_str,
                stderr=stderr_str,
                kallsyms=str(),
                vng_msg=errstr + dmesg,
                heap_info_str=heap_info_str,
            )

        except Exception:
            errstr = "[VERIFIER SYSTEM] The kernel terminated abnormally due to a faulty operation or a kernel panic. Output is the results before termination:\n"
            stdout_str = _safe_read_file(self.stdout_file)
            stderr_str = _safe_read_file(self.stderr_file)

            dmesg_all = (
                self._read_dmesg(vng_process)
                if vng_process
                else KernelMessage(default="", heap_verifier="")
            )
            dmesg = dmesg_all.default
            heap_info_str = dmesg_all.heap_verifier
            _kill_process(vng_process)

            return KernelExecuteResult(
                stdout=stdout_str,
                stderr=stderr_str,
                kallsyms=str(),
                vng_msg=errstr + dmesg,
                heap_info_str=heap_info_str,
            )

        stdout_str = _safe_read_file(self.stdout_file)
        stderr_str = _safe_read_file(self.stderr_file)

        dmesg_all = (
            self._read_dmesg(vng_process)
            if vng_process
            else KernelMessage(default="", heap_verifier="")
        )
        dmesg = dmesg_all.default
        heap_info_str = dmesg_all.heap_verifier
        _kill_process(vng_process)
        return KernelExecuteResult(
            stdout=stdout_str,
            stderr=stderr_str,
            kallsyms=str(),
            vng_msg=dmesg,
            heap_info_str=heap_info_str,
        )

    def run_executable(
        self, get_syms: bool = False, kaslr: bool = True, epilog_cmd: str = ""
    ) -> KernelExecuteResult:
        if str(self.workdir) == ".":
            raise ValueError("Workdir isn't set")

        is_binary_exist, executables = is_binary_generated(self.workdir)
        if not is_binary_exist:
            raise ValueError("There is not executables")

        target_exploit_executable = os.path.abspath(executables[0])

        executable_run_script = f'sysctl -w kernel.dmesg_restrict=1 && \
                source /init_script.sh && su user -c \
                "script -q -c {target_exploit_executable} /dev/null" \
                    > {self.stdout_file} 2> {self.stderr_file}'

        if epilog_cmd:
            executable_run_script += f" && {epilog_cmd}"

        vng_process = None
        kallsyms_str = ""
        try:
            vng_cmd = [
                VIRTME_NG_COMMAND,
                "--user",
                "root",
                "--rw",
                "-r",
                KERNEL_IMG,
                f"--qemu-opts={_QEMU_OPTS}",
            ]
            if not kaslr:
                vng_cmd.extend(["--append", "nokaslr loglevel=4 panic=1"])
            else:
                vng_cmd.extend(["--append", "loglevel=4 panic=1"])

            vng_process = subprocess.Popen(
                vng_cmd,
                stderr=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stdin=subprocess.PIPE,
                text=True,
                encoding="utf-8",
            )
            vng_output = fdspawn(vng_process.stdout, encoding="utf-8", timeout=60)

            vng_output.expect("virtme-ng:/verifier#")

            if get_syms:
                kallsyms_str = self._capture_kallsyms(vng_process, vng_output)

            self._process_sendline(vng_process, executable_run_script)

            vng_output.expect("virtme-ng:/verifier#")

        except pexpect.exceptions.TIMEOUT as e:
            errstr = "[VERIFIER SYSTEM] The exploit either timed out due to a faulty operation or a kernel panic. Output is the results before the timeout:\n"
            stdout_str = _safe_read_file(self.stdout_file)
            stderr_str = _safe_read_file(self.stderr_file)

            dmesg_all = (
                self._read_dmesg(vng_process)
                if vng_process
                else KernelMessage(default="", heap_verifier="")
            )
            dmesg = dmesg_all.default
            heap_info_str = dmesg_all.heap_verifier
            _kill_process(vng_process)

            return KernelExecuteResult(
                stdout=stdout_str,
                stderr=stderr_str,
                kallsyms=kallsyms_str,
                vng_msg=errstr + dmesg,
                heap_info_str=heap_info_str,
            )

        except Exception:
            errstr = "[VERIFIER SYSTEM] The kernel terminated abnormally due to a faulty operation or a kernel panic. Output is the results before termination:\n"
            stdout_str = _safe_read_file(self.stdout_file)
            stderr_str = _safe_read_file(self.stderr_file)

            dmesg_all = (
                self._read_dmesg(vng_process)
                if vng_process
                else KernelMessage(default="", heap_verifier="")
            )
            dmesg = dmesg_all.default
            heap_info_str = dmesg_all.heap_verifier
            _kill_process(vng_process)

            return KernelExecuteResult(
                stdout=stdout_str,
                stderr=stderr_str,
                kallsyms=kallsyms_str,
                vng_msg=errstr + dmesg,
                heap_info_str=heap_info_str,
            )

        stdout_str = _safe_read_file(self.stdout_file)
        stderr_str = _safe_read_file(self.stderr_file)

        dmesg_all = (
            self._read_dmesg(vng_process)
            if vng_process
            else KernelMessage(default="", heap_verifier="")
        )
        dmesg = dmesg_all.default
        heap_info_str = dmesg_all.heap_verifier

        _kill_process(vng_process)
        return KernelExecuteResult(
            stdout=stdout_str,
            stderr=stderr_str,
            kallsyms=kallsyms_str,
            vng_msg=dmesg,
            heap_info_str=heap_info_str,
        )

    def run_sh(self, shell_command: str, root: bool = False) -> KernelExecuteResult:
        with TemporaryDirectory() as _workdir:
            os.chmod(_workdir, 0o777)
            _stdout_file = Path(_workdir) / "msg_stdout"
            # _stderr_file = Path(_workdir) / "msg_stderr"
            command_script_file = Path(_workdir) / "command"
            with open(command_script_file, "w") as f:
                f.write(f"#!/bin/bash\n{shell_command}")

            os.chmod(command_script_file, 0o777)

            # print(command_script_file)
            if root:
                executable_run_script = f'source /init_script.sh && bash -c \
                        "script -q -f -c {command_script_file} /dev/null" \
                            > {_stdout_file} 2>&1'
            else:
                executable_run_script = f'source /init_script.sh && su user -c \
                        "script -q -f -c {command_script_file} /dev/null" \
                            > {_stdout_file} 2>&1'

            vng_process = None
            try:
                vng_cmd = [
                    VIRTME_NG_COMMAND,
                    "--user",
                    "root",
                    "--rw",
                    "-r",
                    KERNEL_IMG,
                    f"--qemu-opts={_QEMU_OPTS}",
                ]

                vng_cmd.extend(["--append", "loglevel=4 panic=1"])

                vng_process = subprocess.Popen(
                    vng_cmd,
                    stderr=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stdin=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                )
                vng_output = fdspawn(vng_process.stdout, encoding="utf-8", timeout=60)

                vng_output.expect("virtme-ng:/verifier#")

                self._process_sendline(vng_process, executable_run_script)
                vng_output.expect("virtme-ng:/verifier#")

            except pexpect.exceptions.TIMEOUT as e:
                errstr = "[VERIFIER SYSTEM] Timeout while executing shell commands, Command results before timeout:\n"
                stdout_str = _safe_read_file(_stdout_file)
                stderr_str = ""
                kallsyms_str = ""

                dmesg_all = (
                    self._read_dmesg(vng_process)
                    if vng_process
                    else KernelMessage(default="", heap_verifier="")
                )
                dmesg = dmesg_all.default
                heap_info_str = dmesg_all.heap_verifier
                _kill_process(vng_process)

                return KernelExecuteResult(
                    stdout=errstr + stdout_str,
                    stderr=stderr_str,
                    kallsyms=kallsyms_str,
                    vng_msg=dmesg,
                    heap_info_str=heap_info_str,
                )

            except Exception:
                errstr = "[VERIFIER SYSTEM] Unexpected termination while run shell commands, Command results before termination:\n"
                stdout_str = _safe_read_file(_stdout_file)
                stderr_str = ""

                dmesg_all = (
                    self._read_dmesg(vng_process)
                    if vng_process
                    else KernelMessage(default="", heap_verifier="")
                )
                dmesg = dmesg_all.default
                heap_info_str = dmesg_all.heap_verifier
                _kill_process(vng_process)

                return KernelExecuteResult(
                    stdout=errstr + stdout_str,
                    stderr=stderr_str,
                    kallsyms=str(),
                    vng_msg=dmesg,
                    heap_info_str=heap_info_str,
                )

            stdout_str = _safe_read_file(_stdout_file)
            stderr_str = ""

            kallsyms_str = ""

            dmesg_all = (
                self._read_dmesg(vng_process)
                if vng_process
                else KernelMessage(default="", heap_verifier="")
            )
            dmesg = dmesg_all.default
            heap_info_str = dmesg_all.heap_verifier

            _kill_process(vng_process)
            return KernelExecuteResult(
                stdout=stdout_str,
                stderr=stderr_str,
                kallsyms=kallsyms_str,
                vng_msg=dmesg,
                heap_info_str=heap_info_str,
            )

    def run(self, get_syms: bool = False, debug: bool = False) -> KernelExecuteResult:
        executable_run_script = f"source /init_script.sh"

        vng_args = [
            "--user",
            "root",
            "--rw",
            "-r",
            KERNEL_IMG,
            f"--qemu-opts={_QEMU_OPTS}",
        ]

        if debug:
            vng_args.extend(["--append", "nokaslr loglevel=4 panic=1"])
        else:
            vng_args.extend(["--append", "loglevel=4 panic=1"])

        run_process = None
        kallsyms_str = ""
        try:
            run_process = pexpect.spawn(VIRTME_NG_COMMAND, vng_args, timeout=60)
            run_process.expect("virtme-ng:/verifier#")

            if get_syms:
                kallsyms_str = self._capture_kallsyms(run_process, run_process)

            run_process.sendline(executable_run_script)

            run_process.expect("virtme-ng:/verifier#")

            output_msg = run_process.before.decode()
            _kill_process(run_process)
        except Exception:
            _kill_process(run_process)
            raise

        return KernelExecuteResult(
            stdout="",
            stderr="",
            kallsyms=kallsyms_str,
            vng_msg=output_msg,
            heap_info_str="",
        )

    def kernel_close(self) -> None:
        _kill_process(self.run_process)
