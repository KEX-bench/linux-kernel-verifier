from pathlib import Path

from verifier.runner import KernelExecutor, KernelExecuteResult


def get_capabilities() -> str:
    kernel_executor = KernelExecutor(Path())

    kernel_execute_result: KernelExecuteResult = kernel_executor.run_sh("capsh --print")

    return kernel_execute_result.stdout
