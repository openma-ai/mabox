"""Exception hierarchy for the Mabox Python SDK."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .exec import ExecResult


class MaboxError(Exception):
    """Base exception raised by the Mabox Python SDK."""


class MaboxApiError(MaboxError):
    """Raised when `mabox-control-server` or `mabox-edge-proxy` returns a non-2xx HTTP status."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"mabox API ({status}): {message}")
        self.status = status
        self.api_message = message


class ExecError(MaboxError):
    """Raised by `ExecResult.throw_if_failed()` when a guest command exits with a non-zero code."""

    def __init__(self, message: str, result: ExecResult) -> None:
        super().__init__(message)
        self.result = result
        self.exit_code = result.exit_code
        self.stdout = result.text()
        self.stderr = result.stderr_text()
