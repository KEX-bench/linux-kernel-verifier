from __future__ import annotations

from typing import Any, TypeVar

from pydantic import BaseModel


ModelT = TypeVar("ModelT", bound=BaseModel)


def validate_model(model_type: type[ModelT], payload: Any) -> ModelT:
    model_validate = getattr(model_type, "model_validate", None)
    if callable(model_validate):
        return model_validate(payload)
    return model_type.parse_obj(payload)


def dump_model_json(model: BaseModel) -> str:
    model_dump_json = getattr(model, "model_dump_json", None)
    if callable(model_dump_json):
        return model_dump_json()
    return model.json()
