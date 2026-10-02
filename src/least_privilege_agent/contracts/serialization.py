"""Bounded JSON decoding and versioned canonical encoding for wire contracts."""

import hashlib
import json
from typing import Any

from pydantic import BaseModel, TypeAdapter

from .base import MAX_INTEGER, MAX_JSON_DEPTH, MAX_WIRE_BYTES


class WireError(ValueError):
    pass


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise WireError("duplicate JSON key")
        result[key] = value
    return result


def _reject_number(value):
    raise WireError("non-integer JSON number")


def _check(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise WireError("JSON nesting limit exceeded")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if not -MAX_INTEGER <= value <= MAX_INTEGER:
            raise WireError("integer outside signed 63-bit magnitude")
    elif type(value) is str:
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise WireError("invalid Unicode scalar") from exc
    elif type(value) is list:
        for item in value:
            _check(item, depth + 1)
    elif type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise WireError("JSON keys must be strings")
            _check(key, depth + 1)
            _check(item, depth + 1)
    else:
        raise WireError("unsupported JSON value type")


def _decode_bounded_json(raw: bytes | str, *, max_bytes: int) -> Any:
    try:
        encoded = raw.encode("utf-8", errors="strict") if isinstance(raw, str) else raw
        if not isinstance(encoded, bytes) or len(encoded) > max_bytes:
            raise WireError("JSON payload must be bounded bytes or text")
        value = json.loads(
            encoded.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
        _check(value)
        return value
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise WireError("invalid JSON payload") from exc


def decode_json(raw: bytes | str) -> Any:
    return _decode_bounded_json(raw, max_bytes=MAX_WIRE_BYTES)


def canonical_bytes(value: BaseModel | Any) -> bytes:
    data = value.model_dump(mode="json") if isinstance(value, BaseModel) else value
    _check(data)
    return json.dumps(
        data, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def digest(value: BaseModel | Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def parse_wire[T](schema: type[T] | TypeAdapter[T], raw: bytes | str) -> T:
    value = decode_json(raw)
    adapter = schema if isinstance(schema, TypeAdapter) else TypeAdapter(schema)
    return adapter.validate_json(canonical_bytes(value), strict=True)
