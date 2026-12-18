from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class VerifierRequest(BaseModel):
    proc: str
    args: dict[str, Any] = {}


class ExploitInput(BaseModel):
    make_script: str
    exploit_code: str
    src_filename: str


class GDBInput(ExploitInput):
    script: str


class KASANInput(ExploitInput):
    pass


class ValidateInput(ExploitInput):
    pass


class GetOffsetInput(BaseModel):
    symbols: list[str]


class PaholeInput(BaseModel):
    type_name: str


class ShellInput(BaseModel):
    root: bool
    shell_command: str
