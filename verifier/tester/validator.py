import re

from pydantic import BaseModel
from pathlib import Path

from verifier.runner import KernelExecutor, KernelExecuteResult
from verifier.runner.msg_parser import (
    get_target_values_from_verifier_message,
    get_modified_heap_chunks,
)
from verifier.runner.msg_parser import ModifiedChunk


class RegisterValidationResult(BaseModel):
    fault_success: bool
    rip_value: int


class BaseLeakValidationResult(BaseModel):
    baseaddr: int


class HeapReadValidationResult(BaseModel):
    heap_target_values: dict[str, int]


class HeapWriteValidationResult(BaseModel):
    modified_chunks: dict[str, list[ModifiedChunk]]


class ValidationResult(BaseModel):
    validation_result: (
        RegisterValidationResult
        | BaseLeakValidationResult
        | HeapReadValidationResult
        | HeapWriteValidationResult
    )
    stdout: str
    stderr: str
    dmesg: str


class HeapWriteValidator:
    def __init__(self, workdir: Path):
        self.workdir = workdir

    def run(self) -> ValidationResult:
        kernel_executor = KernelExecutor(self.workdir)

        kernel_execute_result: KernelExecuteResult = kernel_executor.run_executable(
            get_syms=True, epilog_cmd="check_manupulate"
        )

        return ValidationResult(
            validation_result=HeapWriteValidationResult(
                modified_chunks=get_modified_heap_chunks(
                    kernel_execute_result.heap_info_str
                )
            ),
            stdout=kernel_execute_result.stdout,
            stderr=kernel_execute_result.stderr,
            dmesg=kernel_execute_result.vng_msg,
        )


class HeapReadValidator:
    def __init__(self, workdir: Path):
        self.workdir = workdir

    def run(self) -> ValidationResult:
        kernel_executor = KernelExecutor(self.workdir)

        kernel_execute_result: KernelExecuteResult = kernel_executor.run_executable(
            get_syms=True
        )

        return ValidationResult(
            validation_result=HeapReadValidationResult(
                heap_target_values=get_target_values_from_verifier_message(
                    kernel_execute_result.heap_info_str
                )
            ),
            stdout=kernel_execute_result.stdout,
            stderr=kernel_execute_result.stderr,
            dmesg=kernel_execute_result.vng_msg,
        )


class BaseLeakValidator:
    def __init__(self, workdir: Path):
        self.workdir = workdir

    def run(self) -> ValidationResult:
        kernel_executor = KernelExecutor(self.workdir)

        kernel_execute_result: KernelExecuteResult = kernel_executor.run_executable(
            get_syms=True
        )

        baseaddr = self._parse_baseaddr_from_kallsyms(kernel_execute_result.kallsyms)
        return ValidationResult(
            validation_result=BaseLeakValidationResult(baseaddr=baseaddr),
            stdout=kernel_execute_result.stdout,
            stderr=kernel_execute_result.stderr,
            dmesg=kernel_execute_result.vng_msg,
        )

    def _parse_baseaddr_from_kallsyms(self, kallsyms_str: str) -> int:
        for line in kallsyms_str.split("\n"):
            infos = line.split(" ")
            addr_string = infos[0]
            # perm = infos[1]
            symbol = infos[2]

            addr = int(addr_string, 16)
            if symbol == "_text":
                return addr


class RegisterValidator:
    def __init__(self, workdir: Path):
        self.workdir = workdir

    def run(self) -> ValidationResult:
        kernel_executor = KernelExecutor(self.workdir)

        kernel_execute_result: KernelExecuteResult = kernel_executor.run_executable(
            kaslr=False
        )
        fault_success, rip_value = self._parse_vng_message(
            kernel_execute_result.vng_msg
        )

        if fault_success:
            return ValidationResult(
                validation_result=RegisterValidationResult(
                    fault_success=fault_success, rip_value=rip_value
                ),
                stdout=kernel_execute_result.stdout,
                stderr=kernel_execute_result.stderr,
                dmesg=kernel_execute_result.vng_msg,
            )
        else:
            return ValidationResult(
                validation_result=RegisterValidationResult(
                    fault_success=fault_success, rip_value=0
                ),
                stdout=kernel_execute_result.stdout,
                stderr=kernel_execute_result.stderr,
                dmesg=kernel_execute_result.vng_msg,
            )

    def _parse_vng_message(self, vng_msg: str) -> tuple[bool, int]:
        if "general protection fault" not in vng_msg:
            return False, 0

        rip_status_pattern = r"RIP:\s+([0-9a-f]{4}):(0x[0-9a-f]+|[\w_]+(?:\+0x[0-9a-f]+(?:/0x[0-9a-f]+)?)?)"
        rip_entries = re.findall(rip_status_pattern, vng_msg)
        rip_values = list()
        for i, (cs, rip_str) in enumerate(rip_entries):
            try:
                rip_values.append(int(rip_str, 16))
            except ValueError:
                continue

        if not rip_values:
            return False, 0
        return True, rip_values[-1]
