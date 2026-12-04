"""Automatic Linux-primary / macOS-offload command routing for Mabox sandboxes.

Commands execute by default inside a cheap, high-concurrency Linux sandbox
(`pool="default"`). When a command invokes an Apple-exclusive developer tool
(`xcodebuild`, `xcrun`, `simctl`, `codesign`, `notarytool`, `productbuild`,
`ibtool`, `actool`, `pkgbuild`, `xcresulttool`, `xcode-select`, `pod`)—either
directly or deeply nested inside a shell script, Makefile, `pnpm`, or CI step—
:class:`AppleRouter` / :class:`AsyncAppleRouter` transparently:

1. Lazily acquires (or resumes) a macOS sandbox on `pool="macos-arm64"`.
2. Syncs the workspace archive from Linux to macOS via `/v1/sandboxes/{id}/archive`.
3. Executes the exact argv/cwd/env on macOS (normalizing `xcrun` subtools like `simctl`).
4. Syncs generated build outputs/artifacts back from macOS to Linux.
5. Relays exact binary stdout, stderr, and exit status back to the waiting Linux process.
6. Releases the Mac 2-VM slot according to `macos_lifecycle` (`"reuse"`, `"pause"`, or `"ephemeral"`).

If a command never invokes an Apple tool, zero macOS sandboxes are created or billed.
"""

from __future__ import annotations

import asyncio
import base64
import posixpath
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Literal,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from .apple_shim import (
    APPLE_TOOLS,
    DEFAULT_FORWARD_ENV_KEYS,
    SHIM,
    RoutingMemory,
    ShimRequest,
    build_shim_mailbox_tar,
    classify_command,
    command_signature,
    filter_forward_env,
    parse_shim_request,
    resolve_macos_command,
    translate_guest_cwd,
    wrap_command_with_apple_shims,
)
from .errors import MaboxApiError, MaboxError
from .exec import ExecCommand, ExecResult
from .sandbox import AsyncSandbox, Sandbox

MacosLifecycle = Literal["reuse", "pause", "ephemeral"]
ExecutionTarget = Literal["linux", "macos", "hybrid"]


@dataclass(frozen=True)
class AppleRoutingConfig:
    """Configuration for :class:`AppleRouter` and :class:`AsyncAppleRouter`."""

    linux_pool: str = "default"
    macos_pool: str = "macos-arm64"
    macos_image_ref: str = "macos"
    macos_profile: Optional[str] = None
    macos_vcpu_count: int = 4
    macos_memory_mib: int = 4096
    macos_ready_timeout_ms: int = 120_000
    macos_queue_if_unavailable: bool = True
    macos_lifecycle: MacosLifecycle = "reuse"
    workspace_dir: Optional[str] = "/workspace"
    macos_workspace_dir: Optional[str] = None
    sync_workspace: bool = True
    apple_tools: Tuple[str, ...] = APPLE_TOOLS
    forward_env_keys: Tuple[str, ...] = DEFAULT_FORWARD_ENV_KEYS
    direct_apple_fast_path: bool = True
    poll_interval_secs: float = 0.05
    archive_max_bytes: Optional[int] = None
    repo_key: Optional[str] = None
    mailbox_root: Optional[str] = None

    def effective_macos_workspace_dir(self) -> Optional[str]:
        return self.macos_workspace_dir if self.macos_workspace_dir is not None else self.workspace_dir


@dataclass(frozen=True)
class OffloadedAppleCall:
    """Telemetry record for one Apple tool invocation routed to macOS."""

    tool: str
    resolved_command: Tuple[str, ...]
    linux_cwd: Optional[str]
    macos_cwd: Optional[str]
    exit_code: int
    duration_ms: int
    sync_to_macos_bytes: int
    sync_from_macos_bytes: int
    macos_sandbox_id: str
    direct: bool = False


@dataclass(frozen=True)
class AppleExecResult:
    """Result of an auto-routed execution across Linux and macOS pools."""

    result: ExecResult
    target: ExecutionTarget
    offloaded_calls: Tuple[OffloadedAppleCall, ...] = ()
    linux_duration_ms: int = 0
    macos_duration_ms: int = 0
    macos_sandbox_id: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.result.ok

    @property
    def exit_code(self) -> int:
        return self.result.exit_code

    @property
    def stdout(self) -> bytes:
        return self.result.stdout

    @property
    def stderr(self) -> bytes:
        return self.result.stderr

    def text(self, encoding: str = "utf-8", errors: str = "replace") -> str:
        return self.result.text(encoding=encoding, errors=errors)

    def stderr_text(self, encoding: str = "utf-8", errors: str = "replace") -> str:
        return self.result.stderr_text(encoding=encoding, errors=errors)

    def throw_if_failed(self) -> AppleExecResult:
        self.result.throw_if_failed()
        return self


def _choose_mailbox_path(config: AppleRoutingConfig) -> str:
    token = secrets.token_hex(8)
    if config.mailbox_root:
        base = posixpath.normpath(config.mailbox_root)
    else:
        ws = posixpath.normpath(config.workspace_dir) if config.workspace_dir else ""
        base = "/var/tmp" if ws == "/tmp" or ws.startswith("/tmp/") else "/tmp"
    return posixpath.join(base, f"mabox-apple-{token}")


def _is_not_found_error(err: Exception) -> bool:
    if isinstance(err, MaboxApiError) and err.status in (404, 410):
        return True
    msg = str(err).lower()
    return "no such file" in msg or "not found" in msg or "enoent" in msg


def _fallback_install_shims_cmd(mailbox: str, tools: Sequence[str]) -> Tuple[List[str], Dict[str, str]]:
    shim_b64 = base64.b64encode(SHIM.encode("utf-8")).decode("ascii")
    clean_tools = [
        posixpath.basename(str(t).strip())
        for t in tools
        if str(t).strip() and "/" not in str(t) and str(t) not in (".", "..")
    ]
    script = (
        'set -eu; '
        'umask 077; '
        'mkdir -p "$1/bin" "$1/queue"; '
        'shift; '
        'for tool in "$@"; do '
        '  printf "%s" "$MABOX_APPLE_SHIM_B64" | base64 -d > "$MABOX_APPLE_MAILBOX_INIT/bin/$tool"; '
        '  chmod 0755 "$MABOX_APPLE_MAILBOX_INIT/bin/$tool"; '
        'done'
    )
    return (
        ["/bin/sh", "-c", script, "mabox-shim-init", mailbox, *clean_tools],
        {
            "MABOX_APPLE_SHIM_B64": shim_b64,
            "MABOX_APPLE_MAILBOX_INIT": mailbox,
        },
    )


# =============================================================================
# Synchronous Router
# =============================================================================


class AppleRouter:
    """Synchronous Linux-primary router with transparent macOS Apple tool offloading."""

    def __init__(
        self,
        linux_sandbox: Sandbox,
        *,
        config: Optional[AppleRoutingConfig] = None,
        macos_sandbox: Optional[Sandbox] = None,
        macos_sandbox_factory: Optional[Callable[[], Sandbox]] = None,
        memory: Optional[RoutingMemory] = None,
        owns_linux_sandbox: bool = False,
    ) -> None:
        self.linux_sandbox = linux_sandbox
        self.config = config or AppleRoutingConfig()
        self.memory = memory if memory is not None else RoutingMemory()
        self._owns_linux_sandbox = owns_linux_sandbox
        self._macos_sandbox: Optional[Sandbox] = macos_sandbox
        self._owns_macos_sandbox: bool = macos_sandbox is None
        self._macos_paused: bool = False
        self._macos_sandbox_factory = macos_sandbox_factory
        self._mailbox: Optional[str] = None
        self._closed: bool = False
        self._macos_lock = threading.Lock()

    @classmethod
    def open(
        cls,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        edge_endpoint: Optional[str] = None,
        edge_token: Optional[str] = None,
        tenant: Optional[str] = None,
        linux_image_ref: str = "/rootfs.ext4",
        linux_template: Optional[str] = None,
        linux_profile: Optional[str] = None,
        linux_vcpu_count: int = 2,
        linux_memory_mib: int = 1024,
        linux_ready_timeout_ms: int = 60_000,
        linux_queue_if_unavailable: bool = True,
        config: Optional[AppleRoutingConfig] = None,
        memory: Optional[RoutingMemory] = None,
    ) -> AppleRouter:
        cfg = config or AppleRoutingConfig()
        linux_sb = Sandbox.create(
            endpoint=endpoint,
            token=token,
            edge_endpoint=edge_endpoint,
            edge_token=edge_token,
            tenant=tenant,
            pool=cfg.linux_pool,
            template=linux_template,
            image_ref=linux_image_ref,
            profile=linux_profile,
            vcpu_count=linux_vcpu_count,
            memory_mib=linux_memory_mib,
            ready_timeout_ms=linux_ready_timeout_ms,
            queue_if_unavailable=linux_queue_if_unavailable,
        )
        return cls(linux_sb, config=cfg, memory=memory, owns_linux_sandbox=True)

    @property
    def macos_sandbox(self) -> Optional[Sandbox]:
        return self._macos_sandbox

    @property
    def mailbox_path(self) -> Optional[str]:
        return self._mailbox

    def __enter__(self) -> AppleRouter:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _ensure_mailbox(self) -> str:
        if self._mailbox is not None:
            return self._mailbox
        mailbox = _choose_mailbox_path(self.config)
        tar_bytes = build_shim_mailbox_tar(self.config.apple_tools)
        try:
            self.linux_sandbox.fs.upload_archive(mailbox, tar_bytes, create_parents=True)
        except Exception:
            cmd, env = _fallback_install_shims_cmd(mailbox, self.config.apple_tools)
            self.linux_sandbox.exec(cmd, env=env).wait().throw_if_failed()
        self._mailbox = mailbox
        return mailbox

    def _acquire_macos_sandbox(self) -> Sandbox:
        with self._macos_lock:
            if self._macos_sandbox is not None:
                if self._macos_paused:
                    self._macos_sandbox.resume(timeout_ms=self.config.macos_ready_timeout_ms)
                    self._macos_paused = False
                return self._macos_sandbox
            if self._macos_sandbox_factory is not None:
                sb = self._macos_sandbox_factory()
            else:
                client = self.linux_sandbox.client
                sb = Sandbox.create(
                    endpoint=client.endpoint,
                    token=client.token,
                    edge_endpoint=client.edge_endpoint,
                    edge_token=client.edge_token,
                    tenant=self.linux_sandbox.tenant,
                    pool=self.config.macos_pool,
                    image_ref=self.config.macos_image_ref,
                    profile=self.config.macos_profile,
                    vcpu_count=self.config.macos_vcpu_count,
                    memory_mib=self.config.macos_memory_mib,
                    ready_timeout_ms=self.config.macos_ready_timeout_ms,
                    queue_if_unavailable=self.config.macos_queue_if_unavailable,
                    labels={"mabox.apple_router.linux_sandbox": self.linux_sandbox.id},
                )
            self._macos_sandbox = sb
            self._macos_paused = False
            return sb

    def _after_run_release_macos(self) -> None:
        with self._macos_lock:
            sb = self._macos_sandbox
            if sb is None or not self._owns_macos_sandbox:
                return
            if self.config.macos_lifecycle == "pause" and not self._macos_paused:
                sb.pause(timeout_ms=self.config.macos_ready_timeout_ms)
                self._macos_paused = True
            elif self.config.macos_lifecycle == "ephemeral":
                self._macos_sandbox = None
                self._macos_paused = False
                sb.destroy()

    def _sync_linux_to_macos(self, macos_sb: Sandbox) -> int:
        ws = self.config.workspace_dir
        mac_ws = self.config.effective_macos_workspace_dir()
        if not self.config.sync_workspace or not ws or not mac_ws:
            return 0
        try:
            stat = self.linux_sandbox.fs.stat(ws)
            if not stat.exists:
                return 0
        except Exception:
            return 0
        tar_bytes = self.linux_sandbox.fs.download_archive(
            ws, max_bytes=self.config.archive_max_bytes
        )
        macos_sb.fs.upload_archive(
            mac_ws,
            tar_bytes,
            create_parents=True,
            max_bytes=self.config.archive_max_bytes,
        )
        return len(tar_bytes)

    def _sync_macos_to_linux(self, macos_sb: Sandbox) -> int:
        ws = self.config.workspace_dir
        mac_ws = self.config.effective_macos_workspace_dir()
        if not self.config.sync_workspace or not ws or not mac_ws:
            return 0
        try:
            stat = macos_sb.fs.stat(mac_ws)
            if not stat.exists:
                return 0
        except Exception:
            return 0
        tar_bytes = macos_sb.fs.download_archive(
            mac_ws, max_bytes=self.config.archive_max_bytes
        )
        self.linux_sandbox.fs.upload_archive(
            ws,
            tar_bytes,
            create_parents=True,
            max_bytes=self.config.archive_max_bytes,
        )
        return len(tar_bytes)

    def _execute_on_macos(
        self,
        *,
        tool: str,
        resolved_argv: Sequence[str],
        linux_cwd: Optional[str],
        env: Optional[Mapping[str, str]],
        timeout_ms: Optional[int],
        direct: bool,
    ) -> Tuple[ExecResult, OffloadedAppleCall]:
        t0 = time.monotonic()
        macos_sb = self._acquire_macos_sandbox()
        to_bytes = self._sync_linux_to_macos(macos_sb)
        mac_cwd = translate_guest_cwd(
            linux_cwd, self.config.workspace_dir, self.config.effective_macos_workspace_dir()
        )
        mac_res = macos_sb.exec(
            list(resolved_argv),
            cwd=mac_cwd,
            env=dict(env) if env else None,
            timeout_ms=timeout_ms,
        ).wait()
        from_bytes = self._sync_macos_to_linux(macos_sb)
        dur_ms = int((time.monotonic() - t0) * 1000)
        call = OffloadedAppleCall(
            tool=tool,
            resolved_command=tuple(resolved_argv),
            linux_cwd=linux_cwd,
            macos_cwd=mac_cwd,
            exit_code=mac_res.exit_code,
            duration_ms=dur_ms,
            sync_to_macos_bytes=to_bytes,
            sync_from_macos_bytes=from_bytes,
            macos_sandbox_id=macos_sb.id,
            direct=direct,
        )
        return mac_res, call

    def _handle_shim_call(
        self,
        call_dir: str,
        *,
        base_forward_env: Mapping[str, str],
        timeout_ms: Optional[int],
        offloaded_calls: List[OffloadedAppleCall],
        on_apple_call: Optional[Callable[[OffloadedAppleCall], None]],
    ) -> None:
        req_bytes = self.linux_sandbox.fs.read_file(posixpath.join(call_dir, "request"))
        env_bytes: Optional[bytes] = None
        try:
            env_bytes = self.linux_sandbox.fs.read_file(posixpath.join(call_dir, "env"))
        except Exception as err:
            if not _is_not_found_error(err):
                raise
        req: ShimRequest = parse_shim_request(req_bytes, env_raw=env_bytes)
        merged_env = dict(base_forward_env)
        merged_env.update(req.env)
        mac_prog, mac_args = resolve_macos_command(req.tool, req.args)
        try:
            mac_res, call_info = self._execute_on_macos(
                tool=req.tool,
                resolved_argv=[mac_prog, *mac_args],
                linux_cwd=req.cwd,
                env=merged_env,
                timeout_ms=timeout_ms,
                direct=False,
            )
            offloaded_calls.append(call_info)
            if on_apple_call is not None:
                on_apple_call(call_info)
            self.linux_sandbox.fs.write_file(posixpath.join(call_dir, "stdout"), mac_res.stdout)
            self.linux_sandbox.fs.write_file(posixpath.join(call_dir, "stderr"), mac_res.stderr)
            exit_byte = max(0, min(255, int(mac_res.exit_code)))
            self.linux_sandbox.fs.write_file(
                posixpath.join(call_dir, "done"), f"{exit_byte}\n".encode("ascii")
            )
        except Exception as err:
            self.linux_sandbox.fs.write_file(posixpath.join(call_dir, "stdout"), b"")
            self.linux_sandbox.fs.write_file(
                posixpath.join(call_dir, "stderr"),
                f"mabox: Apple offload for {req.tool} failed: {err}\n".encode("utf-8"),
            )
            self.linux_sandbox.fs.write_file(posixpath.join(call_dir, "done"), b"125\n")

    def run(
        self,
        command: ExecCommand,
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_ms: Optional[int] = None,
        on_apple_call: Optional[Callable[[OffloadedAppleCall], None]] = None,
    ) -> AppleExecResult:
        """Executes ``command`` with automatic Linux/macOS routing."""
        if self._closed:
            raise MaboxError("AppleRouter is already closed")

        mem_key = command_signature(command, repo_key=self.config.repo_key)
        decision = classify_command(
            command,
            apple_tools=self.config.apple_tools,
            memory=self.memory,
            memory_key=mem_key,
        )
        base_forward_env = filter_forward_env(env, allowed_keys=self.config.forward_env_keys)

        # Direct Apple command fast-path: skip Linux shell & polling altogether.
        if (
            self.config.direct_apple_fast_path
            and decision.target == "macos"
            and decision.direct_macos_argv is not None
        ):
            merged_env = dict(base_forward_env)
            merged_env.update(decision.direct_env)
            try:
                mac_res, call_info = self._execute_on_macos(
                    tool=decision.matched_tool or decision.direct_macos_argv[0],
                    resolved_argv=decision.direct_macos_argv,
                    linux_cwd=cwd or self.config.workspace_dir,
                    env=merged_env,
                    timeout_ms=timeout_ms,
                    direct=True,
                )
                if on_apple_call is not None:
                    on_apple_call(call_info)
            finally:
                self._after_run_release_macos()
            self.memory.record(
                mem_key,
                touched_apple=True,
                tools=(call_info.tool,),
                target="macos",
            )
            return AppleExecResult(
                result=mac_res,
                target="macos",
                offloaded_calls=(call_info,),
                linux_duration_ms=0,
                macos_duration_ms=call_info.duration_ms,
                macos_sandbox_id=call_info.macos_sandbox_id,
            )

        # Linux-primary path with transparent PATH shims for nested Apple invocations.
        mailbox = self._ensure_mailbox()
        queue_dir = posixpath.join(mailbox, "queue")
        wrapped_cmd, wrapped_env = wrap_command_with_apple_shims(
            command,
            mailbox,
            env=env,
            forward_env_keys=self.config.forward_env_keys,
        )

        stop_event = threading.Event()
        offloaded_calls: List[OffloadedAppleCall] = []
        poller_errors: List[Exception] = []
        handled_calls: Set[str] = set()

        def poll_loop() -> None:
            while not stop_event.is_set():
                try:
                    entries = self.linux_sandbox.fs.list_dir(queue_dir)
                except Exception as err:
                    if not _is_not_found_error(err):
                        poller_errors.append(err)
                    stop_event.wait(self.config.poll_interval_secs)
                    continue

                did_work = False
                for entry in sorted(entries, key=lambda e: e.name):
                    if not entry.is_dir or entry.name in handled_calls:
                        continue
                    call_dir = posixpath.join(queue_dir, entry.name)
                    req_path = posixpath.join(call_dir, "request")
                    try:
                        req_stat = self.linux_sandbox.fs.stat(req_path)
                        if not req_stat.exists:
                            continue
                    except Exception:
                        continue
                    handled_calls.add(entry.name)
                    did_work = True
                    try:
                        self._handle_shim_call(
                            call_dir,
                            base_forward_env=base_forward_env,
                            timeout_ms=timeout_ms,
                            offloaded_calls=offloaded_calls,
                            on_apple_call=on_apple_call,
                        )
                    except Exception as err:
                        poller_errors.append(err)
                if not did_work:
                    stop_event.wait(self.config.poll_interval_secs)

        poller = threading.Thread(
            target=poll_loop, name=f"mabox-apple-poller-{self.linux_sandbox.id}", daemon=True
        )
        t0 = time.monotonic()
        poller.start()
        try:
            linux_res = self.linux_sandbox.exec(
                wrapped_cmd,
                cwd=cwd,
                env=wrapped_env,
                timeout_ms=timeout_ms,
            ).wait()
        finally:
            stop_event.set()
            poller.join(timeout=max(5.0, self.config.poll_interval_secs * 20))
            if offloaded_calls:
                self._after_run_release_macos()

        total_ms = int((time.monotonic() - t0) * 1000)
        macos_ms = sum(c.duration_ms for c in offloaded_calls)
        linux_ms = max(0, total_ms - macos_ms)
        target: ExecutionTarget = "hybrid" if offloaded_calls else "linux"
        self.memory.record(
            mem_key,
            touched_apple=bool(offloaded_calls),
            tools=[c.tool for c in offloaded_calls],
            target=target,
        )
        return AppleExecResult(
            result=linux_res,
            target=target,
            offloaded_calls=tuple(offloaded_calls),
            linux_duration_ms=linux_ms,
            macos_duration_ms=macos_ms,
            macos_sandbox_id=offloaded_calls[-1].macos_sandbox_id if offloaded_calls else None,
        )

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        errors: List[Exception] = []
        if self._mailbox is not None:
            mailbox = self._mailbox
            self._mailbox = None
            try:
                self.linux_sandbox.fs.rm(mailbox, recursive=True, force=True)
            except Exception as err:
                errors.append(err)
        with self._macos_lock:
            mac_sb = self._macos_sandbox
            self._macos_sandbox = None
            self._macos_paused = False
        if mac_sb is not None and self._owns_macos_sandbox:
            try:
                mac_sb.destroy()
            except Exception as err:
                errors.append(err)
        if self._owns_linux_sandbox:
            try:
                self.linux_sandbox.destroy()
            except Exception as err:
                errors.append(err)
        if errors:
            # Best-effort cleanup; ignore benign errors if sandbox already stopped.
            pass


# =============================================================================
# Asyncio Router
# =============================================================================


class AsyncAppleRouter:
    """Asyncio Linux-primary router with transparent macOS Apple tool offloading."""

    def __init__(
        self,
        linux_sandbox: AsyncSandbox,
        *,
        config: Optional[AppleRoutingConfig] = None,
        macos_sandbox: Optional[AsyncSandbox] = None,
        macos_sandbox_factory: Optional[Callable[[], Awaitable[AsyncSandbox]]] = None,
        memory: Optional[RoutingMemory] = None,
        owns_linux_sandbox: bool = False,
    ) -> None:
        self.linux_sandbox = linux_sandbox
        self.config = config or AppleRoutingConfig()
        self.memory = memory if memory is not None else RoutingMemory()
        self._owns_linux_sandbox = owns_linux_sandbox
        self._macos_sandbox: Optional[AsyncSandbox] = macos_sandbox
        self._owns_macos_sandbox: bool = macos_sandbox is None
        self._macos_paused: bool = False
        self._macos_sandbox_factory = macos_sandbox_factory
        self._mailbox: Optional[str] = None
        self._closed: bool = False
        self._macos_lock = asyncio.Lock()

    @classmethod
    async def open(
        cls,
        *,
        endpoint: Optional[str] = None,
        token: Optional[str] = None,
        edge_endpoint: Optional[str] = None,
        edge_token: Optional[str] = None,
        tenant: Optional[str] = None,
        linux_image_ref: str = "/rootfs.ext4",
        linux_template: Optional[str] = None,
        linux_profile: Optional[str] = None,
        linux_vcpu_count: int = 2,
        linux_memory_mib: int = 1024,
        linux_ready_timeout_ms: int = 60_000,
        linux_queue_if_unavailable: bool = True,
        config: Optional[AppleRoutingConfig] = None,
        memory: Optional[RoutingMemory] = None,
    ) -> AsyncAppleRouter:
        cfg = config or AppleRoutingConfig()
        linux_sb = await AsyncSandbox.create(
            endpoint=endpoint,
            token=token,
            edge_endpoint=edge_endpoint,
            edge_token=edge_token,
            tenant=tenant,
            pool=cfg.linux_pool,
            template=linux_template,
            image_ref=linux_image_ref,
            profile=linux_profile,
            vcpu_count=linux_vcpu_count,
            memory_mib=linux_memory_mib,
            ready_timeout_ms=linux_ready_timeout_ms,
            queue_if_unavailable=linux_queue_if_unavailable,
        )
        return cls(linux_sb, config=cfg, memory=memory, owns_linux_sandbox=True)

    @property
    def macos_sandbox(self) -> Optional[AsyncSandbox]:
        return self._macos_sandbox

    @property
    def mailbox_path(self) -> Optional[str]:
        return self._mailbox

    async def __aenter__(self) -> AsyncAppleRouter:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def _ensure_mailbox(self) -> str:
        if self._mailbox is not None:
            return self._mailbox
        mailbox = _choose_mailbox_path(self.config)
        tar_bytes = build_shim_mailbox_tar(self.config.apple_tools)
        try:
            await self.linux_sandbox.fs.upload_archive(mailbox, tar_bytes, create_parents=True)
        except Exception:
            cmd, env = _fallback_install_shims_cmd(mailbox, self.config.apple_tools)
            (await self.linux_sandbox.exec(cmd, env=env)).throw_if_failed()
        self._mailbox = mailbox
        return mailbox

    async def _acquire_macos_sandbox(self) -> AsyncSandbox:
        async with self._macos_lock:
            if self._macos_sandbox is not None:
                if self._macos_paused:
                    await self._macos_sandbox.resume(timeout_ms=self.config.macos_ready_timeout_ms)
                    self._macos_paused = False
                return self._macos_sandbox
            if self._macos_sandbox_factory is not None:
                sb = await self._macos_sandbox_factory()
            else:
                client = self.linux_sandbox.client
                sb = await AsyncSandbox.create(
                    endpoint=client.endpoint,
                    token=client.token,
                    edge_endpoint=client.edge_endpoint,
                    edge_token=client.edge_token,
                    tenant=self.linux_sandbox.tenant,
                    pool=self.config.macos_pool,
                    image_ref=self.config.macos_image_ref,
                    profile=self.config.macos_profile,
                    vcpu_count=self.config.macos_vcpu_count,
                    memory_mib=self.config.macos_memory_mib,
                    ready_timeout_ms=self.config.macos_ready_timeout_ms,
                    queue_if_unavailable=self.config.macos_queue_if_unavailable,
                    labels={"mabox.apple_router.linux_sandbox": self.linux_sandbox.id},
                )
            self._macos_sandbox = sb
            self._macos_paused = False
            return sb

    async def _after_run_release_macos(self) -> None:
        async with self._macos_lock:
            sb = self._macos_sandbox
            if sb is None or not self._owns_macos_sandbox:
                return
            if self.config.macos_lifecycle == "pause" and not self._macos_paused:
                await sb.pause(timeout_ms=self.config.macos_ready_timeout_ms)
                self._macos_paused = True
            elif self.config.macos_lifecycle == "ephemeral":
                self._macos_sandbox = None
                self._macos_paused = False
                await sb.destroy()

    async def _sync_linux_to_macos(self, macos_sb: AsyncSandbox) -> int:
        ws = self.config.workspace_dir
        mac_ws = self.config.effective_macos_workspace_dir()
        if not self.config.sync_workspace or not ws or not mac_ws:
            return 0
        try:
            stat = await self.linux_sandbox.fs.stat(ws)
            if not stat.exists:
                return 0
        except Exception:
            return 0
        tar_bytes = await self.linux_sandbox.fs.download_archive(
            ws, max_bytes=self.config.archive_max_bytes
        )
        await macos_sb.fs.upload_archive(
            mac_ws,
            tar_bytes,
            create_parents=True,
            max_bytes=self.config.archive_max_bytes,
        )
        return len(tar_bytes)

    async def _sync_macos_to_linux(self, macos_sb: AsyncSandbox) -> int:
        ws = self.config.workspace_dir
        mac_ws = self.config.effective_macos_workspace_dir()
        if not self.config.sync_workspace or not ws or not mac_ws:
            return 0
        try:
            stat = await macos_sb.fs.stat(mac_ws)
            if not stat.exists:
                return 0
        except Exception:
            return 0
        tar_bytes = await macos_sb.fs.download_archive(
            mac_ws, max_bytes=self.config.archive_max_bytes
        )
        await self.linux_sandbox.fs.upload_archive(
            ws,
            tar_bytes,
            create_parents=True,
            max_bytes=self.config.archive_max_bytes,
        )
        return len(tar_bytes)

    async def _execute_on_macos(
        self,
        *,
        tool: str,
        resolved_argv: Sequence[str],
        linux_cwd: Optional[str],
        env: Optional[Mapping[str, str]],
        timeout_ms: Optional[int],
        direct: bool,
    ) -> Tuple[ExecResult, OffloadedAppleCall]:
        t0 = time.monotonic()
        macos_sb = await self._acquire_macos_sandbox()
        to_bytes = await self._sync_linux_to_macos(macos_sb)
        mac_cwd = translate_guest_cwd(
            linux_cwd, self.config.workspace_dir, self.config.effective_macos_workspace_dir()
        )
        mac_res = await macos_sb.exec(
            list(resolved_argv),
            cwd=mac_cwd,
            env=dict(env) if env else None,
            timeout_ms=timeout_ms,
        )
        from_bytes = await self._sync_macos_to_linux(macos_sb)
        dur_ms = int((time.monotonic() - t0) * 1000)
        call = OffloadedAppleCall(
            tool=tool,
            resolved_command=tuple(resolved_argv),
            linux_cwd=linux_cwd,
            macos_cwd=mac_cwd,
            exit_code=mac_res.exit_code,
            duration_ms=dur_ms,
            sync_to_macos_bytes=to_bytes,
            sync_from_macos_bytes=from_bytes,
            macos_sandbox_id=macos_sb.id,
            direct=direct,
        )
        return mac_res, call

    async def _handle_shim_call(
        self,
        call_dir: str,
        *,
        base_forward_env: Mapping[str, str],
        timeout_ms: Optional[int],
        offloaded_calls: List[OffloadedAppleCall],
        on_apple_call: Optional[Callable[[OffloadedAppleCall], Union[None, Awaitable[None]]]],
    ) -> None:
        req_bytes = await self.linux_sandbox.fs.read_file(posixpath.join(call_dir, "request"))
        env_bytes: Optional[bytes] = None
        try:
            env_bytes = await self.linux_sandbox.fs.read_file(posixpath.join(call_dir, "env"))
        except Exception as err:
            if not _is_not_found_error(err):
                raise
        req = parse_shim_request(req_bytes, env_raw=env_bytes)
        merged_env = dict(base_forward_env)
        merged_env.update(req.env)
        mac_prog, mac_args = resolve_macos_command(req.tool, req.args)
        try:
            mac_res, call_info = await self._execute_on_macos(
                tool=req.tool,
                resolved_argv=[mac_prog, *mac_args],
                linux_cwd=req.cwd,
                env=merged_env,
                timeout_ms=timeout_ms,
                direct=False,
            )
            offloaded_calls.append(call_info)
            if on_apple_call is not None:
                maybe = on_apple_call(call_info)
                if maybe is not None:
                    await maybe
            await self.linux_sandbox.fs.write_file(
                posixpath.join(call_dir, "stdout"), mac_res.stdout
            )
            await self.linux_sandbox.fs.write_file(
                posixpath.join(call_dir, "stderr"), mac_res.stderr
            )
            exit_byte = max(0, min(255, int(mac_res.exit_code)))
            await self.linux_sandbox.fs.write_file(
                posixpath.join(call_dir, "done"), f"{exit_byte}\n".encode("ascii")
            )
        except Exception as err:
            await self.linux_sandbox.fs.write_file(posixpath.join(call_dir, "stdout"), b"")
            await self.linux_sandbox.fs.write_file(
                posixpath.join(call_dir, "stderr"),
                f"mabox: Apple offload for {req.tool} failed: {err}\n".encode("utf-8"),
            )
            await self.linux_sandbox.fs.write_file(posixpath.join(call_dir, "done"), b"125\n")

    async def run(
        self,
        command: ExecCommand,
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_ms: Optional[int] = None,
        on_apple_call: Optional[Callable[[OffloadedAppleCall], Union[None, Awaitable[None]]]] = None,
    ) -> AppleExecResult:
        """Executes ``command`` asynchronously with automatic Linux/macOS routing."""
        if self._closed:
            raise MaboxError("AsyncAppleRouter is already closed")

        mem_key = command_signature(command, repo_key=self.config.repo_key)
        decision = classify_command(
            command,
            apple_tools=self.config.apple_tools,
            memory=self.memory,
            memory_key=mem_key,
        )
        base_forward_env = filter_forward_env(env, allowed_keys=self.config.forward_env_keys)

        if (
            self.config.direct_apple_fast_path
            and decision.target == "macos"
            and decision.direct_macos_argv is not None
        ):
            merged_env = dict(base_forward_env)
            merged_env.update(decision.direct_env)
            try:
                mac_res, call_info = await self._execute_on_macos(
                    tool=decision.matched_tool or decision.direct_macos_argv[0],
                    resolved_argv=decision.direct_macos_argv,
                    linux_cwd=cwd or self.config.workspace_dir,
                    env=merged_env,
                    timeout_ms=timeout_ms,
                    direct=True,
                )
                if on_apple_call is not None:
                    maybe = on_apple_call(call_info)
                    if maybe is not None:
                        await maybe
            finally:
                await self._after_run_release_macos()
            self.memory.record(
                mem_key,
                touched_apple=True,
                tools=(call_info.tool,),
                target="macos",
            )
            return AppleExecResult(
                result=mac_res,
                target="macos",
                offloaded_calls=(call_info,),
                linux_duration_ms=0,
                macos_duration_ms=call_info.duration_ms,
                macos_sandbox_id=call_info.macos_sandbox_id,
            )

        mailbox = await self._ensure_mailbox()
        queue_dir = posixpath.join(mailbox, "queue")
        wrapped_cmd, wrapped_env = wrap_command_with_apple_shims(
            command,
            mailbox,
            env=env,
            forward_env_keys=self.config.forward_env_keys,
        )

        stop_event = asyncio.Event()
        offloaded_calls: List[OffloadedAppleCall] = []
        handled_calls: Set[str] = set()

        async def poll_loop() -> None:
            while not stop_event.is_set():
                try:
                    entries = await self.linux_sandbox.fs.list_dir(queue_dir)
                except Exception:
                    try:
                        await asyncio.wait_for(
                            stop_event.wait(), timeout=self.config.poll_interval_secs
                        )
                    except asyncio.TimeoutError:
                        pass
                    continue

                did_work = False
                for entry in sorted(entries, key=lambda e: e.name):
                    if not entry.is_dir or entry.name in handled_calls:
                        continue
                    call_dir = posixpath.join(queue_dir, entry.name)
                    req_path = posixpath.join(call_dir, "request")
                    try:
                        req_stat = await self.linux_sandbox.fs.stat(req_path)
                        if not req_stat.exists:
                            continue
                    except Exception:
                        continue
                    handled_calls.add(entry.name)
                    did_work = True
                    await self._handle_shim_call(
                        call_dir,
                        base_forward_env=base_forward_env,
                        timeout_ms=timeout_ms,
                        offloaded_calls=offloaded_calls,
                        on_apple_call=on_apple_call,
                    )
                if not did_work:
                    try:
                        await asyncio.wait_for(
                            stop_event.wait(), timeout=self.config.poll_interval_secs
                        )
                    except asyncio.TimeoutError:
                        pass

        t0 = time.monotonic()
        poller = asyncio.create_task(poll_loop())
        try:
            linux_res = await self.linux_sandbox.exec(
                wrapped_cmd,
                cwd=cwd,
                env=wrapped_env,
                timeout_ms=timeout_ms,
            )
        finally:
            stop_event.set()
            try:
                await asyncio.wait_for(poller, timeout=max(5.0, self.config.poll_interval_secs * 20))
            except Exception:
                poller.cancel()
            if offloaded_calls:
                await self._after_run_release_macos()

        total_ms = int((time.monotonic() - t0) * 1000)
        macos_ms = sum(c.duration_ms for c in offloaded_calls)
        linux_ms = max(0, total_ms - macos_ms)
        target: ExecutionTarget = "hybrid" if offloaded_calls else "linux"
        self.memory.record(
            mem_key,
            touched_apple=bool(offloaded_calls),
            tools=[c.tool for c in offloaded_calls],
            target=target,
        )
        return AppleExecResult(
            result=linux_res,
            target=target,
            offloaded_calls=tuple(offloaded_calls),
            linux_duration_ms=linux_ms,
            macos_duration_ms=macos_ms,
            macos_sandbox_id=offloaded_calls[-1].macos_sandbox_id if offloaded_calls else None,
        )

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._mailbox is not None:
            mailbox = self._mailbox
            self._mailbox = None
            try:
                await self.linux_sandbox.fs.rm(mailbox, recursive=True, force=True)
            except Exception:
                pass
        async with self._macos_lock:
            mac_sb = self._macos_sandbox
            self._macos_sandbox = None
            self._macos_paused = False
        if mac_sb is not None and self._owns_macos_sandbox:
            try:
                await mac_sb.destroy()
            except Exception:
                pass
        if self._owns_linux_sandbox:
            try:
                await self.linux_sandbox.destroy()
            except Exception:
                pass
