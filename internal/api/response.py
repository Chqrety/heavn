from __future__ import annotations

import json
from typing import Protocol, runtime_checkable

# Standard API error codes defined in CONTRACTS.md.
ErrCodeInvalidRequest: str = "INVALID_REQUEST"
ErrCodeInvalidPath: str = "INVALID_PATH"
ErrCodeNotFound: str = "NOT_FOUND"
ErrCodeConflict: str = "CONFLICT"
ErrCodeRuntimeUnavailable: str = "RUNTIME_UNAVAILABLE"
ErrCodeUpdateFailed: str = "UPDATE_FAILED"
ErrCodeInternalError: str = "INTERNAL_ERROR"


class ResponseWriter(Protocol):
    def SetHeader(self, key: str, value: str) -> None: ...
    def WriteHeader(self, status: int) -> None: ...
    def Write(self, data: bytes) -> None: ...


@runtime_checkable
class _DictSerializable(Protocol):
    def to_dict(self) -> dict[str, object]: ...


def writeJSON(w: ResponseWriter, status: int, payload: object) -> None:
    serializable: object = payload.to_dict() if isinstance(payload, _DictSerializable) else payload
    w.SetHeader("Content-Type", "application/json; charset=utf-8")
    w.WriteHeader(status)
    encoded = json.dumps(serializable, separators=(",", ":"), ensure_ascii=False) + "\n"
    w.Write(encoded.encode("utf-8"))


def writeError(
    w: ResponseWriter,
    status: int,
    code: str,
    message: str,
    details: dict[str, object] | None = None,
) -> None:
    error_body: dict[str, object] = {
        "code": code,
        "message": message,
    }
    if details:
        error_body["details"] = details

    writeJSON(w, status, {"error": error_body})
