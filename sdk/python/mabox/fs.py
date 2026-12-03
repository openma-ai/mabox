"""Injection-safe binary & text filesystem API (sync & asyncio) with direct
control-plane/edge binary RPCs, streaming tar archives, and `/bin/sh` fallback."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any, Callable, List, Optional, Protocol, Union

from .errors import MaboxApiError, MaboxError
from .exec import AsyncExecProcess, ExecCommand, ExecProcess


@dataclass(frozen=True)
class PathStat:
    exists: bool
    is_dir: bool
    is_file: bool
    size_bytes: int
    mode: int


@dataclass(frozen=True)
class DirEntry:
    name: str
    is_dir: bool
    is_file: bool
    size_bytes: int
    mode: int


@dataclass(frozen=True)
class ArchiveTransferResult:
    total_bytes: int
    entries: int


def _assert_absolute_path(file_path: str) -> None:
    if not file_path.startswith("/") or "\0" in file_path:
        raise ValueError(f"sandbox path must be a clean absolute path: {file_path!r}")


def _should_fallback(error: Exception, allow_fallback: bool) -> bool:
    if not allow_fallback or not isinstance(error, MaboxApiError):
        return False
    if error.status in (501, 405):
        return True
    return error.status == 404 and "sandbox not found" not in str(error)


class SyncDirectFsDriver(Protocol):
    fallback_on_unsupported: bool

    def read_file(self, path: str, max_bytes: Optional[int] = None) -> bytes: ...
    def write_file(
        self, path: str, data: bytes, *, create_parents: bool = False, mode: Optional[int] = None
    ) -> None: ...
    def stat(self, path: str) -> PathStat: ...
    def list_dir(self, path: str) -> List[DirEntry]: ...
    def upload_archive(
        self,
        dest_dir: str,
        tar_bytes: bytes,
        *,
        create_parents: bool = False,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> ArchiveTransferResult: ...
    def download_archive(
        self,
        remote_path: str,
        *,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> bytes: ...


class AsyncDirectFsDriver(Protocol):
    fallback_on_unsupported: bool

    async def read_file(self, path: str, max_bytes: Optional[int] = None) -> bytes: ...
    async def write_file(
        self, path: str, data: bytes, *, create_parents: bool = False, mode: Optional[int] = None
    ) -> None: ...
    async def stat(self, path: str) -> PathStat: ...
    async def list_dir(self, path: str) -> List[DirEntry]: ...
    async def upload_archive(
        self,
        dest_dir: str,
        tar_bytes: bytes,
        *,
        create_parents: bool = False,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> ArchiveTransferResult: ...
    async def download_archive(
        self,
        remote_path: str,
        *,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> bytes: ...


class SandboxFS:
    """Synchronous injection-safe binary/text filesystem and streaming tar archive API."""

    def __init__(
        self,
        exec_fn: Callable[..., ExecProcess],
        direct: Optional[SyncDirectFsDriver] = None,
    ) -> None:
        self._exec = exec_fn
        self._direct = direct

    def read_file(self, file_path: str, *, max_bytes: Optional[int] = None) -> bytes:
        _assert_absolute_path(file_path)
        if self._direct is not None:
            try:
                return self._direct.read_file(file_path, max_bytes=max_bytes)
            except Exception as err:
                if not _should_fallback(err, self._direct.fallback_on_unsupported):
                    raise
        res = self._exec(
            ["/bin/sh", "-c", 'base64 "$1" | tr -d "\\n"', "--", file_path]
        ).wait()
        res.throw_if_failed()
        return base64.b64decode(res.text().strip())

    def read_text(
        self, file_path: str, *, max_bytes: Optional[int] = None, encoding: str = "utf-8"
    ) -> str:
        return self.read_file(file_path, max_bytes=max_bytes).decode(encoding)

    def write_file(
        self,
        file_path: str,
        data: Union[str, bytes, bytearray],
        *,
        create_parents: bool = False,
        mode: Optional[int] = None,
    ) -> None:
        _assert_absolute_path(file_path)
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if self._direct is not None:
            try:
                self._direct.write_file(
                    file_path, raw, create_parents=create_parents, mode=mode
                )
                return
            except Exception as err:
                if not _should_fallback(err, self._direct.fallback_on_unsupported):
                    raise
        b64 = base64.b64encode(raw).decode("ascii")
        mode_octal = format(mode, "o") if mode is not None else ""
        res = self._exec(
            [
                "/bin/sh",
                "-c",
                'set -eu; if [ "$2" = "1" ]; then mkdir -p "$(dirname "$1")"; fi; '
                'printf "%s" "$MABOX_FS_B64" | base64 -d > "$1"; '
                'if [ -n "$3" ]; then chmod "$3" "$1"; fi',
                "--",
                file_path,
                "1" if create_parents else "0",
                mode_octal,
            ],
            env={"MABOX_FS_B64": b64},
        ).wait()
        res.throw_if_failed()

    def stat(self, file_path: str) -> PathStat:
        _assert_absolute_path(file_path)
        if self._direct is not None:
            try:
                return self._direct.stat(file_path)
            except Exception as err:
                if not _should_fallback(err, self._direct.fallback_on_unsupported):
                    raise
        res = self._exec(
            [
                "/bin/sh",
                "-c",
                'if [ ! -e "$1" ]; then printf "MISSING\\n"; exit 0; fi; '
                'if [ -d "$1" ]; then t=d; else t=f; fi; '
                's=$(wc -c < "$1" 2>/dev/null || echo 0); printf "OK %s %s\\n" "$t" "$s"',
                "--",
                file_path,
            ]
        ).wait()
        res.throw_if_failed()
        return _parse_stat_output(res.text())

    def exists(self, file_path: str) -> bool:
        return self.stat(file_path).exists

    def list_dir(self, dir_path: str) -> List[DirEntry]:
        _assert_absolute_path(dir_path)
        if self._direct is not None:
            try:
                return self._direct.list_dir(dir_path)
            except Exception as err:
                if not _should_fallback(err, self._direct.fallback_on_unsupported):
                    raise
        res = self._exec(
            [
                "/bin/sh",
                "-c",
                'set -eu; for f in "$1"/* "$1"/.[!.]* "$1"/..?*; do [ -e "$f" ] || continue; '
                'b=$(basename "$f"); if [ -d "$f" ]; then printf "d\\t0\\t%s\\n" "$b"; '
                'else s=$(wc -c < "$f" 2>/dev/null || echo 0); printf "f\\t%s\\t%s\\n" "$s" "$b"; fi; done',
                "--",
                dir_path,
            ]
        ).wait()
        res.throw_if_failed()
        return _parse_list_dir_output(res.text())

    def upload_archive(
        self,
        dest_dir: str,
        tar_bytes: Union[bytes, bytearray],
        *,
        create_parents: bool = False,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> ArchiveTransferResult:
        _assert_absolute_path(dest_dir)
        if self._direct is None:
            raise MaboxError("streaming tar archive upload is not supported by this driver")
        return self._direct.upload_archive(
            dest_dir,
            bytes(tar_bytes),
            create_parents=create_parents,
            max_bytes=max_bytes,
            wait_ms=wait_ms,
        )

    def download_archive(
        self,
        remote_path: str,
        *,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> bytes:
        _assert_absolute_path(remote_path)
        if self._direct is None:
            raise MaboxError("streaming tar archive download is not supported by this driver")
        return self._direct.download_archive(
            remote_path, max_bytes=max_bytes, wait_ms=wait_ms
        )

    def mkdir(self, dir_path: str, *, recursive: bool = True) -> None:
        _assert_absolute_path(dir_path)
        cmd: ExecCommand = ["/bin/mkdir", "-p", dir_path] if recursive else ["/bin/mkdir", dir_path]
        self._exec(cmd).wait().throw_if_failed()

    def rm(self, file_path: str, *, recursive: bool = False, force: bool = False) -> None:
        _assert_absolute_path(file_path)
        flags = f"-{'r' if recursive else ''}{'f' if force else ''}"
        cmd: ExecCommand = ["/bin/rm", file_path] if flags == "-" else ["/bin/rm", flags, file_path]
        self._exec(cmd).wait().throw_if_failed()


class AsyncSandboxFS:
    """Asyncio injection-safe binary/text filesystem and streaming tar archive API."""

    def __init__(
        self,
        exec_fn: Callable[..., AsyncExecProcess],
        direct: Optional[AsyncDirectFsDriver] = None,
    ) -> None:
        self._exec = exec_fn
        self._direct = direct

    async def read_file(self, file_path: str, *, max_bytes: Optional[int] = None) -> bytes:
        _assert_absolute_path(file_path)
        if self._direct is not None:
            try:
                return await self._direct.read_file(file_path, max_bytes=max_bytes)
            except Exception as err:
                if not _should_fallback(err, self._direct.fallback_on_unsupported):
                    raise
        res = await self._exec(
            ["/bin/sh", "-c", 'base64 "$1" | tr -d "\\n"', "--", file_path]
        )
        res.throw_if_failed()
        return base64.b64decode(res.text().strip())

    async def read_text(
        self, file_path: str, *, max_bytes: Optional[int] = None, encoding: str = "utf-8"
    ) -> str:
        return (await self.read_file(file_path, max_bytes=max_bytes)).decode(encoding)

    async def write_file(
        self,
        file_path: str,
        data: Union[str, bytes, bytearray],
        *,
        create_parents: bool = False,
        mode: Optional[int] = None,
    ) -> None:
        _assert_absolute_path(file_path)
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if self._direct is not None:
            try:
                await self._direct.write_file(
                    file_path, raw, create_parents=create_parents, mode=mode
                )
                return
            except Exception as err:
                if not _should_fallback(err, self._direct.fallback_on_unsupported):
                    raise
        b64 = base64.b64encode(raw).decode("ascii")
        mode_octal = format(mode, "o") if mode is not None else ""
        res = await self._exec(
            [
                "/bin/sh",
                "-c",
                'set -eu; if [ "$2" = "1" ]; then mkdir -p "$(dirname "$1")"; fi; '
                'printf "%s" "$MABOX_FS_B64" | base64 -d > "$1"; '
                'if [ -n "$3" ]; then chmod "$3" "$1"; fi',
                "--",
                file_path,
                "1" if create_parents else "0",
                mode_octal,
            ],
            env={"MABOX_FS_B64": b64},
        )
        res.throw_if_failed()

    async def stat(self, file_path: str) -> PathStat:
        _assert_absolute_path(file_path)
        if self._direct is not None:
            try:
                return await self._direct.stat(file_path)
            except Exception as err:
                if not _should_fallback(err, self._direct.fallback_on_unsupported):
                    raise
        res = await self._exec(
            [
                "/bin/sh",
                "-c",
                'if [ ! -e "$1" ]; then printf "MISSING\\n"; exit 0; fi; '
                'if [ -d "$1" ]; then t=d; else t=f; fi; '
                's=$(wc -c < "$1" 2>/dev/null || echo 0); printf "OK %s %s\\n" "$t" "$s"',
                "--",
                file_path,
            ]
        )
        res.throw_if_failed()
        return _parse_stat_output(res.text())

    async def exists(self, file_path: str) -> bool:
        return (await self.stat(file_path)).exists

    async def list_dir(self, dir_path: str) -> List[DirEntry]:
        _assert_absolute_path(dir_path)
        if self._direct is not None:
            try:
                return await self._direct.list_dir(dir_path)
            except Exception as err:
                if not _should_fallback(err, self._direct.fallback_on_unsupported):
                    raise
        res = await self._exec(
            [
                "/bin/sh",
                "-c",
                'set -eu; for f in "$1"/* "$1"/.[!.]* "$1"/..?*; do [ -e "$f" ] || continue; '
                'b=$(basename "$f"); if [ -d "$f" ]; then printf "d\\t0\\t%s\\n" "$b"; '
                'else s=$(wc -c < "$f" 2>/dev/null || echo 0); printf "f\\t%s\\t%s\\n" "$s" "$b"; fi; done',
                "--",
                dir_path,
            ]
        )
        res.throw_if_failed()
        return _parse_list_dir_output(res.text())

    async def upload_archive(
        self,
        dest_dir: str,
        tar_bytes: Union[bytes, bytearray],
        *,
        create_parents: bool = False,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> ArchiveTransferResult:
        _assert_absolute_path(dest_dir)
        if self._direct is None:
            raise MaboxError("streaming tar archive upload is not supported by this driver")
        return await self._direct.upload_archive(
            dest_dir,
            bytes(tar_bytes),
            create_parents=create_parents,
            max_bytes=max_bytes,
            wait_ms=wait_ms,
        )

    async def download_archive(
        self,
        remote_path: str,
        *,
        max_bytes: Optional[int] = None,
        wait_ms: Optional[int] = None,
    ) -> bytes:
        _assert_absolute_path(remote_path)
        if self._direct is None:
            raise MaboxError("streaming tar archive download is not supported by this driver")
        return await self._direct.download_archive(
            remote_path, max_bytes=max_bytes, wait_ms=wait_ms
        )

    async def mkdir(self, dir_path: str, *, recursive: bool = True) -> None:
        _assert_absolute_path(dir_path)
        cmd: ExecCommand = ["/bin/mkdir", "-p", dir_path] if recursive else ["/bin/mkdir", dir_path]
        (await self._exec(cmd)).throw_if_failed()

    async def rm(self, file_path: str, *, recursive: bool = False, force: bool = False) -> None:
        _assert_absolute_path(file_path)
        flags = f"-{'r' if recursive else ''}{'f' if force else ''}"
        cmd: ExecCommand = ["/bin/rm", file_path] if flags == "-" else ["/bin/rm", flags, file_path]
        (await self._exec(cmd)).throw_if_failed()


def _parse_stat_output(text: str) -> PathStat:
    out = text.strip()
    if out == "MISSING":
        return PathStat(exists=False, is_dir=False, is_file=False, size_bytes=0, mode=0)
    parts = out.split()
    kind = parts[1] if len(parts) > 1 else "f"
    size_val = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
    return PathStat(
        exists=True,
        is_dir=(kind == "d"),
        is_file=(kind == "f"),
        size_bytes=size_val,
        mode=0o755 if kind == "d" else 0o644,
    )


def _parse_list_dir_output(text: str) -> List[DirEntry]:
    entries: List[DirEntry] = []
    for line in text.splitlines():
        if not line:
            continue
        parts = line.split("\t", 2)
        if len(parts) < 3 or not parts[2]:
            continue
        kind, size_str, name = parts
        entries.append(
            DirEntry(
                name=name,
                is_dir=(kind == "d"),
                is_file=(kind == "f"),
                size_bytes=int(size_str) if size_str.isdigit() else 0,
                mode=0o755 if kind == "d" else 0o644,
            )
        )
    entries.sort(key=lambda e: e.name)
    return entries
