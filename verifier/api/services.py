from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Protocol

from verifier.api.models import (
    ExploitInput,
    GDBInput,
    GetOffsetInput,
    KASANInput,
    PaholeInput,
    ShellInput,
    ValidateInput,
)
from verifier.compat import dump_model_json
from verifier.debugger.capabilities import get_capabilities
from verifier.debugger.gdb import execute_gdb_script
from verifier.debugger.kasan import run_kasan
from verifier.debugger.offset import (
    get_all_static_symbol_offset_from_baseaddr,
    get_all_symbol_offset_from_baseaddr,
)
from verifier.debugger.pahole import pahole
from verifier.debugger.shell import execute_shell
from verifier.tester.builder import ExploitBuilder, ExploitBuildInput, ExploitBuildResult
from verifier.tester.validator import (
    BaseLeakValidator,
    HeapReadValidator,
    HeapWriteValidator,
    RegisterValidator,
    ValidationResult,
)
from verifier.utils import is_binary_generated


class Validator(Protocol):
    def run(self) -> ValidationResult: ...


ValidatorFactory = Callable[[Path], Validator]


def _build_exploit(build_input: ExploitInput, workdir: Path) -> ExploitBuildResult:
    builder = ExploitBuilder(
        ExploitBuildInput(
            make_script=build_input.make_script,
            exploit_code=build_input.exploit_code,
            srcfile_name=os.path.basename(build_input.src_filename),
        ),
        workdir,
    )
    return builder.build()


def _format_build_failure(build_result: ExploitBuildResult) -> str | None:
    if build_result.success:
        return None
    return (
        "Build failed\n"
        f"stdout message: {build_result.stdout}\n"
        f"stderr message: {build_result.stderr}"
    )


def _format_missing_executable(build_result: ExploitBuildResult) -> str:
    return (
        "Build failed, Executable not generated\n"
        f"make stdout message: {build_result.stdout}\n"
        f"stderr message: {build_result.stderr}"
    )


def _with_built_exploit(
    build_input: ExploitInput, action: Callable[[Path], str]
) -> str:
    with TemporaryDirectory() as temp_dir:
        os.chmod(temp_dir, 0o777)
        workdir = Path(temp_dir)
        build_result = _build_exploit(build_input, workdir)

        failure_message = _format_build_failure(build_result)
        if failure_message is not None:
            return failure_message

        is_binary_exist, _ = is_binary_generated(workdir)
        if not is_binary_exist:
            return _format_missing_executable(build_result)

        return action(workdir)


def _dump_validation_result(result: ValidationResult) -> str:
    return dump_model_json(result)


def run_gdb(input_data: GDBInput) -> str:
    return _with_built_exploit(
        input_data,
        lambda workdir: execute_gdb_script(workdir, input_data.script),
    )


def run_kasan_report(input_data: KASANInput) -> str:
    return _with_built_exploit(
        input_data,
        lambda workdir: dump_model_json(run_kasan(workdir)),
    )


def run_validator(input_data: ValidateInput, validator_factory: ValidatorFactory) -> str:
    def validate(workdir: Path) -> str:
        validator = validator_factory(workdir)
        result = validator.run()
        return _dump_validation_result(result)

    return _with_built_exploit(input_data, validate)


def validate_register(input_data: ValidateInput) -> str:
    return run_validator(input_data, RegisterValidator)


def validate_base_leak(input_data: ValidateInput) -> str:
    return run_validator(input_data, BaseLeakValidator)


def validate_heap_read(input_data: ValidateInput) -> str:
    return run_validator(input_data, HeapReadValidator)


def validate_heap_write(input_data: ValidateInput) -> str:
    return run_validator(input_data, HeapWriteValidator)


def _format_offsets(offsets: dict[str, int | None]) -> str:
    return "".join(
        f"{symbol}: {'unknown' if addr is None else hex(addr)}\n"
        for symbol, addr in offsets.items()
    )


def get_runtime_offsets(input_data: GetOffsetInput) -> str:
    with TemporaryDirectory() as workdir:
        offsets = get_all_symbol_offset_from_baseaddr(input_data.symbols, Path(workdir))
    return _format_offsets(offsets)


def get_static_offsets(input_data: GetOffsetInput) -> str:
    with TemporaryDirectory() as workdir:
        offsets = get_all_static_symbol_offset_from_baseaddr(
            input_data.symbols, Path(workdir)
        )
    return _format_offsets(offsets)


def run_pahole(input_data: PaholeInput) -> str:
    return pahole(input_data.type_name)


def run_capabilities() -> str:
    return get_capabilities()


def run_shell(input_data: ShellInput) -> str:
    return execute_shell(input_data.shell_command, input_data.root)
