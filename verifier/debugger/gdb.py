import pexpect

from verifier.config import VMLINUX_IMG
from verifier.runner import KernelExecutor


def execute_gdb_script(workdir: str, gdb_script: str) -> str:
    lines = gdb_script.split("\n")
    for line in reversed(lines):
        if not line.isspace():
            if line.lstrip().startswith("c ") or line.lstrip().startswith("continue"):
                break
            else:
                gdb_script += "\ncontinue\n"
                break

    kernel_executor = KernelExecutor(workdir)

    # Start kernel before attach gdb
    kernel_executor.run_debug_start()

    # Attach gdb
    gdb_process = pexpect.spawn(f'gdb -q {VMLINUX_IMG} -ex "target remote :1234"')
    gdb_process.expect("(gdb)")
    gdb_process.send(gdb_script)

    kernel_executor.run_debug_resume()

    # Wait for the exploit to finish (shell prompt returns) or timeout.
    # This replaces a blanket time.sleep(30) with a proper completion check
    # that returns as soon as execution finishes.
    try:
        kernel_executor.run_process.expect("virtme-ng:/verifier#", timeout=60)
    except (pexpect.exceptions.TIMEOUT, pexpect.exceptions.EOF):
        pass

    gdb_process.expect(pexpect.TIMEOUT, timeout=0)
    stdout = gdb_process.before.decode()
    kernel_executor.kernel_close()
    return stdout
