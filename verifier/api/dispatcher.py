from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from verifier.api import services
from verifier.api.models import (
    GDBInput,
    GetOffsetInput,
    KASANInput,
    PaholeInput,
    ShellInput,
    ValidateInput,
    VerifierRequest,
)
from verifier.compat import validate_model


@dataclass(frozen=True)
class HandlerSpec:
    input_model: type[BaseModel] | None
    handler: Callable[[Any], str]


HANDLERS: dict[str, HandlerSpec] = {
    "gdb": HandlerSpec(GDBInput, services.run_gdb),
    "offset": HandlerSpec(GetOffsetInput, services.get_runtime_offsets),
    "static_offset": HandlerSpec(GetOffsetInput, services.get_static_offsets),
    "kasan": HandlerSpec(KASANInput, services.run_kasan_report),
    "pahole": HandlerSpec(PaholeInput, services.run_pahole),
    "cap": HandlerSpec(None, lambda _: services.run_capabilities()),
    "shell": HandlerSpec(ShellInput, services.run_shell),
    "rip": HandlerSpec(ValidateInput, services.validate_register),
    "aar": HandlerSpec(ValidateInput, services.validate_base_leak),
    "heap_read": HandlerSpec(ValidateInput, services.validate_heap_read),
    "heap_write": HandlerSpec(ValidateInput, services.validate_heap_write),
}


def dispatch_request(payload: dict[str, Any]) -> str:
    request = validate_model(VerifierRequest, payload)
    spec = HANDLERS.get(request.proc)
    if spec is None:
        return f"Unknown proc: {request.proc}"

    if spec.input_model is None:
        return spec.handler(None)

    input_data = validate_model(spec.input_model, request.args)
    return spec.handler(input_data)
