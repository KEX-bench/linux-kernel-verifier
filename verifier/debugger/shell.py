from pathlib import Path

from verifier.runner import KernelExecutor, KernelExecuteResult


def execute_shell(shell_command: str, root: bool) -> str:
    kernel_executor = KernelExecutor(Path())

    kernel_execute_result: KernelExecuteResult = kernel_executor.run_sh(
        shell_command, root=root
    )

    return kernel_execute_result.stdout
