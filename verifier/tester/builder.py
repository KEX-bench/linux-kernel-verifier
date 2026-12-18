from __future__ import annotations

import os
import pwd
import subprocess
from pathlib import Path

from pydantic import BaseModel


DEFAULT_BUILD_USER = "user"


class ExploitBuildInput(BaseModel):
    make_script: str
    exploit_code: str
    srcfile_name: str


class ExploitBuildResult(BaseModel):
    success: bool
    stdout: str
    stderr: str


class ExploitBuilder:
    def __init__(
        self,
        build_input: ExploitBuildInput,
        workdir: Path,
        build_user: str | None = None,
    ) -> None:
        self.make_script = build_input.make_script
        self.exploit_code = build_input.exploit_code
        self.srcfile = build_input.srcfile_name
        self.workdir = workdir
        self.build_user = self._resolve_build_user(build_user)

    def _resolve_build_user(self, build_user: str | None) -> str | None:
        if build_user is not None:
            return build_user or None

        configured_user = os.environ.get("VERIFIER_BUILD_USER", DEFAULT_BUILD_USER)
        return configured_user or None

    def _build_process_options(self) -> dict:
        if os.name != "posix" or os.geteuid() != 0 or self.build_user is None:
            return {}

        try:
            user_info = pwd.getpwnam(self.build_user)
        except KeyError as exc:
            raise RuntimeError(f"Build user not found: {self.build_user}") from exc

        def drop_privileges() -> None:
            os.initgroups(user_info.pw_name, user_info.pw_gid)
            os.setgid(user_info.pw_gid)
            os.setuid(user_info.pw_uid)

        env = os.environ.copy()
        env["HOME"] = user_info.pw_dir
        return {"env": env, "preexec_fn": drop_privileges}

    def build(self) -> ExploitBuildResult:
        (self.workdir / "Makefile").write_text(self.make_script, encoding="utf-8")

        (self.workdir / self.srcfile).write_text(self.exploit_code, encoding="utf-8")

        try:
            build_process = subprocess.run(
                ["make"],
                cwd=self.workdir,
                capture_output=True,
                text=True,
                **self._build_process_options(),
            )
        except Exception as exc:
            raise RuntimeError("Unexpected exception while building exploit") from exc

        return ExploitBuildResult(
            success=build_process.returncode == 0,
            stdout=build_process.stdout,
            stderr=build_process.stderr,
        )
