"""Sync and asyncio streaming command execution handles matching `@mabox/sdk`."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import (
    Any,
    AsyncIterator,
    Awaitable,
    Callable,
    Dict,
    Generator,
    Iterator,
    List,
    Optional,
    Protocol,
    Sequence,
    Tuple,
    Union,
)

from .errors import ExecError, MaboxError

ExecCommand = Union[str, Sequence[str]]


def normalize_command(command: ExecCommand) -> Tuple[str, List[str]]:
    """Normalizes a shell string or argv sequence into `(program, args)`."""
    if isinstance(command, str):
        return "/bin/sh", ["-lc", command]
    items = list(command)
    if not items:
        raise ValueError("command sequence must not be empty")
    return str(items[0]), [str(arg) for arg in items[1:]]


@dataclass(frozen=True)
class ExecSignalResult:
    """Result returned by `POST /v1/exec/{id}/signal` (or edge `/exec/signal`)."""

    operation_id: str
    signal: str
    delivered: bool
    pid: Optional[int] = None
    already_finished: bool = False
    error: Optional[str] = None

    @classmethod
    def from_wire(cls, data: Dict[str, Any]) -> ExecSignalResult:
        return cls(
            operation_id=str(data.get("operation_id", "")),
            signal=str(data.get("signal", "")),
            delivered=bool(data.get("delivered", False)),
            pid=int(data["pid"]) if data.get("pid") is not None else None,
            already_finished=bool(data.get("already_finished", False)),
            error=str(data["error"]) if data.get("error") is not None else None,
        )


@dataclass(frozen=True)
class ExecResult:
    """Completed guest command output, exit code, and optional signed attestation."""

    operation_id: str
    stdout: bytes
    stderr: bytes
    exit_code: int
    attestation: Optional[Dict[str, Any]] = None

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    def text(self, encoding: str = "utf-8", errors: str = "replace") -> str:
        return self.stdout.decode(encoding, errors=errors)

    def stderr_text(self, encoding: str = "utf-8", errors: str = "replace") -> str:
        return self.stderr.decode(encoding, errors=errors)

    def json(self) -> Any:
        return json.loads(self.text())

    def throw_if_failed(self) -> ExecResult:
        if not self.ok:
            raise ExecError(
                f"sandbox command exited with code {self.exit_code}: {self.stderr_text().strip()}",
                self,
            )
        return self


class SyncExecDriver(Protocol):
    def start(self, prefer_stream: bool = False) -> Tuple[str, Optional[ExecResult]]: ...
    def stream(self, operation_id: str) -> Iterator[Dict[str, Any]]: ...
    def await_result(self, operation_id: str) -> ExecResult: ...
    def signal(
        self,
        operation_id: str,
        signal: str,
        wait_ms: Optional[int] = None,
    ) -> ExecSignalResult: ...


class AsyncExecDriver(Protocol):
    async def start(self, prefer_stream: bool = False) -> Tuple[str, Optional[ExecResult]]: ...
    def stream(self, operation_id: str) -> AsyncIterator[Dict[str, Any]]: ...
    async def await_result(self, operation_id: str) -> ExecResult: ...
    async def signal(
        self,
        operation_id: str,
        signal: str,
        wait_ms: Optional[int] = None,
    ) -> ExecSignalResult: ...


class ExecProcess:
    """Synchronous streaming & signalable handle for one sandbox command.

    - `res = sb.exec(["pytest", "-q"]).wait()` resolves to `ExecResult`.
    - `for line in sb.exec("pytest -q").lines(): ...` streams live stdout lines.
    - `proc.signal("SIGTERM")` / `proc.cancel()` / `proc.kill("SIGKILL")` delivers
      POSIX process-group signals.
    """

    def __init__(self, driver: SyncExecDriver) -> None:
        self._driver = driver
        self._started: Optional[Tuple[str, Optional[ExecResult]]] = None
        self._result: Optional[ExecResult] = None
        self._aborted = False

    def _ensure_started(self, prefer_stream: bool = False) -> Tuple[str, Optional[ExecResult]]:
        if self._started is None:
            self._started = self._driver.start(prefer_stream=prefer_stream)
        return self._started

    @property
    def operation_id(self) -> str:
        op_id, _ = self._ensure_started(prefer_stream=True)
        return op_id

    def stdout(self) -> Iterator[bytes]:
        return self._stream_kind("stdout")

    def stderr(self) -> Iterator[bytes]:
        return self._stream_kind("stderr")

    def lines(self, encoding: str = "utf-8", errors: str = "replace") -> Iterator[str]:
        carry = ""
        for chunk in self.stdout():
            carry += chunk.decode(encoding, errors=errors)
            parts = carry.splitlines(keepends=True)
            carry = ""
            for part in parts:
                if part.endswith("\n") or part.endswith("\r"):
                    yield part.rstrip("\r\n")
                else:
                    carry = part
        if carry:
            yield carry

    def _stream_kind(self, target: str) -> Iterator[bytes]:
        op_id, settled = self._ensure_started(prefer_stream=True)
        if settled is not None:
            raw = settled.stdout if target == "stdout" else settled.stderr
            if raw:
                yield raw
            return
        for event in self._driver.stream(op_id):
            if self._aborted:
                return
            kind = event.get("kind")
            if kind == target and event.get("data"):
                yield bytes(event["data"])
            elif kind == "error":
                raise MaboxError(str(event.get("error") or "sandbox exec failed"))

    def wait(self) -> ExecResult:
        if self._result is not None:
            return self._result
        op_id, settled = self._ensure_started(prefer_stream=False)
        if settled is not None:
            self._result = settled
            return settled
        try:
            stdout_chunks: List[bytes] = []
            stderr_chunks: List[bytes] = []
            exit_code: Optional[int] = None
            for event in self._driver.stream(op_id):
                kind = event.get("kind")
                if kind == "stdout" and event.get("data"):
                    stdout_chunks.append(bytes(event["data"]))
                elif kind == "stderr" and event.get("data"):
                    stderr_chunks.append(bytes(event["data"]))
                elif kind == "finished":
                    exit_code = int(event.get("exit_code", 0))
                elif kind == "error":
                    raise MaboxError(str(event.get("error") or "sandbox exec failed"))
            if exit_code is not None:
                self._result = ExecResult(
                    operation_id=op_id,
                    stdout=b"".join(stdout_chunks),
                    stderr=b"".join(stderr_chunks),
                    exit_code=exit_code,
                )
                return self._result
        except MaboxError as exc:
            if str(exc) != "stream_unavailable":
                raise
        self._result = self._driver.await_result(op_id)
        return self._result

    def signal(
        self,
        signal: str = "SIGTERM",
        *,
        wait_ms: Optional[int] = None,
    ) -> ExecSignalResult:
        op_id, settled = self._ensure_started(prefer_stream=True)
        if settled is not None:
            return ExecSignalResult(
                operation_id=op_id,
                signal=signal,
                delivered=False,
                pid=None,
                already_finished=True,
                error=None,
            )
        return self._driver.signal(op_id, signal, wait_ms=wait_ms)

    def cancel(self, *, wait_ms: Optional[int] = None) -> ExecSignalResult:
        self._aborted = True
        return self.signal("SIGTERM", wait_ms=wait_ms)

    def kill(
        self,
        signal: str = "SIGKILL",
        *,
        wait_ms: Optional[int] = None,
    ) -> ExecSignalResult:
        self._aborted = True
        if self._started is None:
            return ExecSignalResult(
                operation_id="",
                signal=signal,
                delivered=False,
                pid=None,
                already_finished=True,
                error=None,
            )
        op_id, settled = self._started
        if settled is not None:
            return ExecSignalResult(
                operation_id=op_id,
                signal=signal,
                delivered=False,
                pid=None,
                already_finished=True,
                error=None,
            )
        return self._driver.signal(op_id, signal, wait_ms=wait_ms)


class AsyncExecProcess:
    """Awaitable `asyncio` streaming & signalable handle for one sandbox command.

    - `res = await sb.exec(["pytest", "-q"])` resolves directly to `ExecResult`.
    - `async for line in sb.exec("pytest -q").lines(): ...` streams live stdout lines.
    - `await proc.signal("SIGTERM")` / `await proc.cancel()` / `await proc.kill("SIGKILL")`.
    """

    def __init__(self, driver: AsyncExecDriver) -> None:
        self._driver = driver
        self._started: Optional[Tuple[str, Optional[ExecResult]]] = None
        self._result: Optional[ExecResult] = None
        self._aborted = False

    async def _ensure_started(
        self, prefer_stream: bool = False
    ) -> Tuple[str, Optional[ExecResult]]:
        if self._started is None:
            self._started = await self._driver.start(prefer_stream=prefer_stream)
        return self._started

    async def operation_id(self) -> str:
        op_id, _ = await self._ensure_started(prefer_stream=True)
        return op_id

    async def stdout(self) -> AsyncIterator[bytes]:
        async for chunk in self._stream_kind("stdout"):
            yield chunk

    async def stderr(self) -> AsyncIterator[bytes]:
        async for chunk in self._stream_kind("stderr"):
            yield chunk

    async def lines(self, encoding: str = "utf-8", errors: str = "replace") -> AsyncIterator[str]:
        carry = ""
        async for chunk in self.stdout():
            carry += chunk.decode(encoding, errors=errors)
            parts = carry.splitlines(keepends=True)
            carry = ""
            for part in parts:
                if part.endswith("\n") or part.endswith("\r"):
                    yield part.rstrip("\r\n")
                else:
                    carry = part
        if carry:
            yield carry

    async def _stream_kind(self, target: str) -> AsyncIterator[bytes]:
        op_id, settled = await self._ensure_started(prefer_stream=True)
        if settled is not None:
            raw = settled.stdout if target == "stdout" else settled.stderr
            if raw:
                yield raw
            return
        async for event in self._driver.stream(op_id):
            if self._aborted:
                return
            kind = event.get("kind")
            if kind == target and event.get("data"):
                yield bytes(event["data"])
            elif kind == "error":
                raise MaboxError(str(event.get("error") or "sandbox exec failed"))

    async def wait(self) -> ExecResult:
        if self._result is not None:
            return self._result
        op_id, settled = await self._ensure_started(prefer_stream=False)
        if settled is not None:
            self._result = settled
            return settled
        try:
            stdout_chunks: List[bytes] = []
            stderr_chunks: List[bytes] = []
            exit_code: Optional[int] = None
            async for event in self._driver.stream(op_id):
                kind = event.get("kind")
                if kind == "stdout" and event.get("data"):
                    stdout_chunks.append(bytes(event["data"]))
                elif kind == "stderr" and event.get("data"):
                    stderr_chunks.append(bytes(event["data"]))
                elif kind == "finished":
                    exit_code = int(event.get("exit_code", 0))
                elif kind == "error":
                    raise MaboxError(str(event.get("error") or "sandbox exec failed"))
            if exit_code is not None:
                self._result = ExecResult(
                    operation_id=op_id,
                    stdout=b"".join(stdout_chunks),
                    stderr=b"".join(stderr_chunks),
                    exit_code=exit_code,
                )
                return self._result
        except MaboxError as exc:
            if str(exc) != "stream_unavailable":
                raise
        self._result = await self._driver.await_result(op_id)
        return self._result

    def __await__(self) -> Generator[Any, None, ExecResult]:
        return self.wait().__await__()

    async def signal(
        self,
        signal: str = "SIGTERM",
        *,
        wait_ms: Optional[int] = None,
    ) -> ExecSignalResult:
        op_id, settled = await self._ensure_started(prefer_stream=True)
        if settled is not None:
            return ExecSignalResult(
                operation_id=op_id,
                signal=signal,
                delivered=False,
                pid=None,
                already_finished=True,
                error=None,
            )
        return await self._driver.signal(op_id, signal, wait_ms=wait_ms)

    async def cancel(self, *, wait_ms: Optional[int] = None) -> ExecSignalResult:
        self._aborted = True
        return await self.signal("SIGTERM", wait_ms=wait_ms)

    async def kill(
        self,
        signal: str = "SIGKILL",
        *,
        wait_ms: Optional[int] = None,
    ) -> ExecSignalResult:
        self._aborted = True
        if self._started is None:
            return ExecSignalResult(
                operation_id="",
                signal=signal,
                delivered=False,
                pid=None,
                already_finished=True,
                error=None,
            )
        op_id, settled = self._started
        if settled is not None:
            return ExecSignalResult(
                operation_id=op_id,
                signal=signal,
                delivered=False,
                pid=None,
                already_finished=True,
                error=None,
            )
        return await self._driver.signal(op_id, signal, wait_ms=wait_ms)
