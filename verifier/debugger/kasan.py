from verifier.runner import KernelExecutor, KernelExecuteResult


def run_kasan(workdir: str) -> str:
    kernel_executor = KernelExecutor(workdir)

    kernel_execute_result: KernelExecuteResult = kernel_executor.run_executable_kasan()
    return kernel_execute_result
