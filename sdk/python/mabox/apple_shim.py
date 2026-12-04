"""PATH shims, command classification, and profile memory for automatic Linux-to-macOS Apple tool routing."""

from __future__ import annotations

import io
import json
import os
import posixpath
import shlex
import tarfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Literal, Mapping, Optional, Sequence, Tuple, Union

from .exec import ExecCommand, normalize_command

APPLE_TOOLS: Tuple[str, ...] = (
    "xcodebuild",
    "xcrun",
    "simctl",
    "codesign",
    "notarytool",
    "productbuild",
    "ibtool",
    "actool",
    "pkgbuild",
    "xcresulttool",
    "xcode-select",
    "pod",
)

# Apple developer tools that live behind `xcrun <tool>` on real macOS rather than `/usr/bin/<tool>`.
XCRUN_SUBTOOLS: FrozenSet[str] = frozenset({"simctl", "notarytool", "xcresulttool"})

DEFAULT_FORWARD_ENV_KEYS: Tuple[str, ...] = (
    "DEVELOPER_DIR",
    "CONFIGURATION",
    "SDKROOT",
    "CODE_SIGNING_ALLOWED",
    "CODE_SIGNING_REQUIRED",
    "CI",
)

_BLOCKED_FORWARD_ENV_KEYS: FrozenSet[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "PWD",
        "OLDPWD",
        "SHLVL",
        "_",
        "TMPDIR",
        "MABOX_APPLE_MAILBOX",
        "MABOX_APPLE_FORWARD_ENV",
    }
)

_SHELL_BASENAMES: FrozenSet[str] = frozenset({"sh", "dash", "ash", "bash", "zsh"})

_SHELL_COMPOUND_MARKERS: Tuple[str, ...] = (
    "&&",
    "||",
    ";",
    "|",
    "\n",
    "\r",
    ">",
    "<",
    "`",
    "$(",
    "&",
)

SHIM = r"""#!/bin/sh
umask 077

fail() {
    printf '%s\n' "mabox: $*" >&2
    exit 125
}

case ${MABOX_APPLE_MAILBOX:-} in
    /*) ;;
    *) fail "missing Apple routing mailbox" ;;
esac
call=$(mktemp -d "$MABOX_APPLE_MAILBOX/queue/call.XXXXXXXXXX") ||
    fail "cannot open Apple routing mailbox"

# A sentinel preserves any trailing newlines in the directory name across
# command substitution. Strip it and the one newline written by pwd.
cwd=$(pwd -P && printf .) || fail "cannot resolve working directory"
cwd=${cwd%?}
cwd=${cwd%?}

if [ -n "${MABOX_APPLE_FORWARD_ENV:-}" ]; then
    old_ifs=$IFS
    IFS=', '
    for key in $MABOX_APPLE_FORWARD_ENV; do
        case $key in
            ''|[0-9]*|*[!A-Za-z0-9_]*) continue ;;
        esac
        eval "mabox_is_set=\${$key+x}"
        if [ -n "$mabox_is_set" ]; then
            eval "mabox_val=\$$key"
            printf '%s=%s\000' "$key" "$mabox_val"
        fi
    done > "$call/env.tmp" && mv "$call/env.tmp" "$call/env" || fail "cannot publish Apple env"
    IFS=$old_ifs
fi

printf '%s\000' "${0##*/}" "$cwd" "$@" > "$call/request.tmp" &&
    mv "$call/request.tmp" "$call/request" || fail "cannot publish Apple command"

while [ ! -s "$call/done" ]; do
    [ -d "$call" ] || fail "Apple routing mailbox closed"
    sleep 0.1 2>/dev/null || sleep 1 || exit 125
done

status=$(cat "$call/done") || fail "cannot read Apple command status"
case $status in
    ''|*[!0-9]*) fail "invalid Apple command status" ;;
esac
[ "$status" -le 255 ] || fail "invalid Apple command status"
cat "$call/stdout" || fail "cannot read Apple command stdout"
cat "$call/stderr" >&2 || fail "cannot read Apple command stderr"
exit "$status"
"""


RouteTarget = Literal["linux", "macos"]


@dataclass(frozen=True)
class ShimRequest:
    """Parsed Apple tool invocation captured by the Linux PATH shim."""

    tool: str
    cwd: str
    args: Tuple[str, ...]
    env: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class RouteDecision:
    """Routing decision produced by :func:`classify_command`."""

    target: RouteTarget
    reason: str
    matched_tool: Optional[str] = None
    direct_macos_argv: Optional[Tuple[str, ...]] = None
    direct_env: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class CommandProfile:
    """Observed routing history for a command signature."""

    key: str
    runs: int
    apple_runs: int
    linux_only_runs: int
    tools_seen: Tuple[str, ...]
    last_target: str
    last_seen_unix_ms: int


def is_safe_forward_env_key(key: str) -> bool:
    """Returns whether an environment variable name is safe to forward across OS boundaries."""
    if not key or key in _BLOCKED_FORWARD_ENV_KEYS:
        return False
    if key.startswith(("LD_", "DYLD_", "MABOX_")):
        return False
    return (key[0].isalpha() or key[0] == "_") and all(c.isalnum() or c == "_" for c in key)


def filter_forward_env(
    env: Optional[Mapping[str, str]],
    *,
    allowed_keys: Optional[Sequence[str]] = None,
) -> Dict[str, str]:
    """Filters an env mapping for forwarding to macOS without leaking Linux runtime vars."""
    if not env:
        return {}
    allow_set = set(allowed_keys) if allowed_keys is not None else None
    out: Dict[str, str] = {}
    for key, value in env.items():
        if not is_safe_forward_env_key(key):
            continue
        if allow_set is not None and key not in allow_set:
            continue
        out[key] = str(value)
    return out


def parse_shim_request(raw: bytes, *, env_raw: Optional[bytes] = None) -> ShimRequest:
    """Decodes the NUL-delimited request file published by :data:`SHIM`."""
    if not raw or not raw.endswith(b"\x00"):
        raise ValueError("malformed Apple shim request: missing NUL terminator")
    parts = [p.decode("utf-8", errors="surrogateescape") for p in raw[:-1].split(b"\x00")]
    if len(parts) < 2 or not parts[0]:
        raise ValueError("malformed Apple shim request: expected tool and cwd")
    tool = posixpath.basename(parts[0])
    cwd = parts[1]
    args = tuple(parts[2:])

    env: Dict[str, str] = {}
    if env_raw:
        trimmed = env_raw[:-1] if env_raw.endswith(b"\x00") else env_raw
        if trimmed:
            for item in trimmed.split(b"\x00"):
                text = item.decode("utf-8", errors="surrogateescape")
                if "=" not in text:
                    continue
                key, value = text.split("=", 1)
                if is_safe_forward_env_key(key):
                    env[key] = value
    return ShimRequest(tool=tool, cwd=cwd, args=args, env=env)


def resolve_macos_command(tool: str, args: Sequence[str]) -> Tuple[str, List[str]]:
    """Resolves a logical Apple tool invocation to the actual macOS executable and argv.

    Tools such as ``simctl``, ``notarytool``, and ``xcresulttool`` are not standalone
    binaries in ``/usr/bin`` on macOS and must be invoked through ``xcrun``.
    """
    base = posixpath.basename(tool)
    if base in XCRUN_SUBTOOLS:
        return "xcrun", [base, *[str(a) for a in args]]
    return base, [str(a) for a in args]


def build_shim_mailbox_tar(tools: Sequence[str] = APPLE_TOOLS) -> bytes:
    """Builds an in-memory POSIX tar archive containing ``bin/<tool>`` shims and ``queue/``."""
    buf = io.BytesIO()
    shim_bytes = SHIM.encode("utf-8")
    now = int(time.time())
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for dir_name, mode in (("bin", 0o755), ("queue", 0o700)):
            info = tarfile.TarInfo(dir_name)
            info.type = tarfile.DIRTYPE
            info.mode = mode
            info.mtime = now
            tf.addfile(info)
        seen: set[str] = set()
        for raw_tool in tools:
            tool = posixpath.basename(str(raw_tool).strip())
            if not tool or tool in seen or "/" in tool or tool in (".", ".."):
                continue
            seen.add(tool)
            info = tarfile.TarInfo(f"bin/{tool}")
            info.size = len(shim_bytes)
            info.mode = 0o755
            info.mtime = now
            tf.addfile(info, io.BytesIO(shim_bytes))
    return buf.getvalue()


def wrap_command_with_apple_shims(
    command: ExecCommand,
    mailbox: str,
    *,
    env: Optional[Mapping[str, str]] = None,
    forward_env_keys: Sequence[str] = DEFAULT_FORWARD_ENV_KEYS,
) -> Tuple[List[str], Dict[str, str]]:
    """Wraps a Linux sandbox command so ``mailbox/bin`` is first on ``PATH`` even under login shells."""
    program, args = normalize_command(command)
    merged_env: Dict[str, str] = dict(env) if env else {}
    merged_env["MABOX_APPLE_MAILBOX"] = mailbox
    safe_keys = [k for k in forward_env_keys if is_safe_forward_env_key(k)]
    if safe_keys and "MABOX_APPLE_FORWARD_ENV" not in merged_env:
        merged_env["MABOX_APPLE_FORWARD_ENV"] = ",".join(safe_keys)
    if "PATH" in merged_env:
        existing = merged_env["PATH"]
        merged_env["PATH"] = f"{mailbox}/bin:{existing}" if existing else f"{mailbox}/bin"

    base = posixpath.basename(program)
    if base in _SHELL_BASENAMES and len(args) >= 2 and args[0] in ("-c", "-lc"):
        injected = (
            'PATH="$MABOX_APPLE_MAILBOX/bin${PATH:+:$PATH}"; export PATH\n'
            + args[1]
        )
        return [program, args[0], injected, *args[2:]], merged_env

    wrapped = [
        "/bin/sh",
        "-c",
        'PATH="$MABOX_APPLE_MAILBOX/bin${PATH:+:$PATH}"; export PATH; exec "$@"',
        "mabox-apple-router",
        program,
        *args,
    ]
    return wrapped, merged_env


def translate_guest_cwd(
    guest_cwd: Optional[str],
    linux_workspace: Optional[str],
    macos_workspace: Optional[str],
) -> Optional[str]:
    """Maps a Linux guest working directory under ``linux_workspace`` to ``macos_workspace``."""
    norm_macos = posixpath.normpath(macos_workspace) if macos_workspace else None
    if not guest_cwd:
        return norm_macos
    norm_cwd = posixpath.normpath(guest_cwd)
    if linux_workspace and norm_macos:
        norm_linux = posixpath.normpath(linux_workspace)
        if norm_cwd == norm_linux:
            return norm_macos
        prefix = "/" if norm_linux == "/" else norm_linux + "/"
        if norm_cwd.startswith(prefix):
            rel = norm_cwd[len(prefix) :]
            if rel and not rel.startswith("..") and "/../" not in f"/{rel}/":
                return posixpath.normpath(posixpath.join(norm_macos, rel))
    return norm_macos


def _unwrap_env_prefix(tokens: Sequence[str]) -> Tuple[List[str], Dict[str, str]]:
    """Strips leading `env` and `KEY=VALUE` assignments from an argv list."""
    idx = 0
    extracted_env: Dict[str, str] = {}
    items = [str(t) for t in tokens]
    while idx < len(items):
        tok = items[idx]
        if posixpath.basename(tok) == "env" and idx == 0:
            idx += 1
            while idx < len(items) and items[idx] in ("-i", "--ignore-environment", "--"):
                end_opts = items[idx] == "--"
                idx += 1
                if end_opts:
                    break
            continue
        if "=" in tok and not tok.startswith("="):
            key, val = tok.split("=", 1)
            if key and (key[0].isalpha() or key[0] == "_") and all(c.isalnum() or c == "_" for c in key):
                if is_safe_forward_env_key(key):
                    extracted_env[key] = val
                idx += 1
                continue
        break
    return items[idx:], extracted_env


def command_signature(command: ExecCommand, *, repo_key: Optional[str] = None) -> str:
    """Computes a stable, normalized key for :class:`RoutingMemory`."""
    program, args = normalize_command(command)
    base = posixpath.basename(program)
    if base in _SHELL_BASENAMES and len(args) >= 2 and args[0] in ("-c", "-lc"):
        sig = f"sh:{' '.join(args[1].split())}"
    else:
        sig = " ".join([base, *args[:4]])
    return f"{repo_key}::{sig}" if repo_key else sig


class RoutingMemory:
    """Thread-safe execution profile memory tracking which commands touch Apple tools."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: Dict[str, CommandProfile] = {}

    def record(
        self,
        key: str,
        *,
        touched_apple: bool,
        tools: Sequence[str] = (),
        target: str = "linux",
        now_unix_ms: Optional[int] = None,
    ) -> CommandProfile:
        ts = now_unix_ms if now_unix_ms is not None else int(time.time() * 1000)
        with self._lock:
            prev = self._entries.get(key)
            seen = set(prev.tools_seen) if prev else set()
            seen.update(posixpath.basename(t) for t in tools if t)
            profile = CommandProfile(
                key=key,
                runs=(prev.runs if prev else 0) + 1,
                apple_runs=(prev.apple_runs if prev else 0) + (1 if touched_apple else 0),
                linux_only_runs=(prev.linux_only_runs if prev else 0) + (0 if touched_apple else 1),
                tools_seen=tuple(sorted(seen)),
                last_target=target,
                last_seen_unix_ms=ts,
            )
            self._entries[key] = profile
            return profile

    def profile_for(self, key: str) -> Optional[CommandProfile]:
        with self._lock:
            return self._entries.get(key)

    def all_profiles(self) -> List[CommandProfile]:
        with self._lock:
            return list(self._entries.values())

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            total_runs = sum(p.runs for p in self._entries.values())
            apple_runs = sum(p.apple_runs for p in self._entries.values())
            linux_only_runs = sum(p.linux_only_runs for p in self._entries.values())
            return {
                "commands_tracked": len(self._entries),
                "total_runs": total_runs,
                "apple_runs": apple_runs,
                "linux_only_runs": linux_only_runs,
                "linux_only_ratio": (linux_only_runs / total_runs) if total_runs else 0.0,
            }

    def save(self, path: Union[str, Path]) -> None:
        with self._lock:
            payload = {
                key: {
                    "runs": p.runs,
                    "apple_runs": p.apple_runs,
                    "linux_only_runs": p.linux_only_runs,
                    "tools_seen": list(p.tools_seen),
                    "last_target": p.last_target,
                    "last_seen_unix_ms": p.last_seen_unix_ms,
                }
                for key, p in self._entries.items()
            }
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, target)

    @classmethod
    def load(cls, path: Union[str, Path]) -> RoutingMemory:
        mem = cls()
        source = Path(path)
        if not source.exists():
            return mem
        raw = json.loads(source.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            for key, item in raw.items():
                if not isinstance(item, dict):
                    continue
                mem._entries[str(key)] = CommandProfile(
                    key=str(key),
                    runs=int(item.get("runs", 0)),
                    apple_runs=int(item.get("apple_runs", 0)),
                    linux_only_runs=int(item.get("linux_only_runs", 0)),
                    tools_seen=tuple(str(t) for t in item.get("tools_seen", ())),
                    last_target=str(item.get("last_target", "linux")),
                    last_seen_unix_ms=int(item.get("last_seen_unix_ms", 0)),
                )
        return mem


def classify_command(
    command: ExecCommand,
    *,
    apple_tools: Sequence[str] = APPLE_TOOLS,
    memory: Optional[RoutingMemory] = None,
    memory_key: Optional[str] = None,
) -> RouteDecision:
    """Deterministically classifies whether a command can fast-path directly to macOS
    or should run in the primary Linux sandbox with transparent Apple PATH shims.
    """
    tool_set = {posixpath.basename(t) for t in apple_tools}
    program, args = normalize_command(command)

    # Check direct argv (including `env KEY=VAL xcodebuild ...`).
    direct_tokens, direct_env = _unwrap_env_prefix([program, *args])
    if direct_tokens:
        base = posixpath.basename(direct_tokens[0])
        if base in tool_set:
            mac_prog, mac_args = resolve_macos_command(base, direct_tokens[1:])
            return RouteDecision(
                target="macos",
                reason="direct_apple_tool",
                matched_tool=base,
                direct_macos_argv=(mac_prog, *mac_args),
                direct_env=direct_env,
            )

    # Check simple single-command shell strings (`"xcodebuild -version"`), keeping
    # compound scripts (`"pnpm build && xcodebuild ..."`) on Linux + PATH shims.
    base = posixpath.basename(program)
    if base in _SHELL_BASENAMES and len(args) == 2 and args[0] in ("-c", "-lc"):
        script = args[1].strip()
        if script and not any(marker in script for marker in _SHELL_COMPOUND_MARKERS):
            try:
                shell_tokens = shlex.split(script)
            except ValueError:
                shell_tokens = []
            unwrapped, shell_env = _unwrap_env_prefix(shell_tokens)
            if unwrapped:
                shell_base = posixpath.basename(unwrapped[0])
                if shell_base in tool_set:
                    mac_prog, mac_args = resolve_macos_command(shell_base, unwrapped[1:])
                    return RouteDecision(
                        target="macos",
                        reason="direct_apple_shell_command",
                        matched_tool=shell_base,
                        direct_macos_argv=(mac_prog, *mac_args),
                        direct_env=shell_env,
                    )

    if memory is not None:
        key = memory_key or command_signature(command)
        profile = memory.profile_for(key)
        if profile is not None and profile.apple_runs > 0:
            return RouteDecision(
                target="linux",
                reason="linux_primary_known_hybrid",
                matched_tool=profile.tools_seen[0] if profile.tools_seen else None,
            )

    return RouteDecision(target="linux", reason="linux_primary_with_apple_shims")
