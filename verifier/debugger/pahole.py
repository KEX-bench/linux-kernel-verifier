import subprocess

from verifier.config import VMLINUX_IMG


PAHOLE_COMMAND = "pahole"


def pahole(type_name: str) -> str:
    cmd = [PAHOLE_COMMAND, "-C", type_name, VMLINUX_IMG]
    result = subprocess.run(cmd, capture_output=True, text=True)

    return result.stdout + "\n" + result.stderr
