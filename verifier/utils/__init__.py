import os
from pathlib import Path


def is_binary_generated(workdir: str | Path) -> tuple[bool, list[str]]:
    executables: list[str] = []
    for path in Path(workdir).iterdir():
        if path.name == ".verifier":
            continue

        if path.is_file() and os.access(path, os.X_OK):
            with path.open("rb") as executable_f:
                magic = executable_f.read(4)

            if magic == b"\x7fELF":
                executables.append(str(path))

    if len(executables) != 1:
        return False, []
    return True, executables
