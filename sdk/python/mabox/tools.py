"""MCP, OpenAI, and Anthropic agent tool-calling helpers for `Sandbox` and `AsyncSandbox`."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Dict, List, Sequence, Union

if TYPE_CHECKING:
    from .sandbox import AsyncSandbox, Sandbox


@dataclass(frozen=True)
class AgentTool:
    """Portable agent tool definition paired with a sync or async callable executor."""

    name: str
    description: str
    input_schema: Dict[str, Any]
    execute: Callable[[Dict[str, Any]], Any]

    def to_mcp_tool(self) -> Dict[str, Any]:
        """Exports the JSON schema in Model Context Protocol (`tools/list`) format."""
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }

    def to_openai_tool(self) -> Dict[str, Any]:
        """Exports the tool schema in OpenAI function-calling format."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.input_schema,
            },
        }

    def to_anthropic_tool(self) -> Dict[str, Any]:
        """Exports the tool schema in Anthropic Messages API tool format."""
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
        }


def to_mcp_tools(tools: Sequence[AgentTool]) -> List[Dict[str, Any]]:
    return [t.to_mcp_tool() for t in tools]


def to_openai_tools(tools: Sequence[AgentTool]) -> List[Dict[str, Any]]:
    return [t.to_openai_tool() for t in tools]


def to_anthropic_tools(tools: Sequence[AgentTool]) -> List[Dict[str, Any]]:
    return [t.to_anthropic_tool() for t in tools]


_EXEC_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "command": {"type": "string", "description": "Shell command to execute inside the sandbox."},
        "cwd": {"type": "string", "description": "Optional working directory."},
        "timeout_ms": {"type": "integer", "description": "Optional execution timeout in ms."},
    },
    "required": ["command"],
}

_READ_FILE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "description": "Absolute guest file path to read."},
    },
    "required": ["path"],
}

_WRITE_FILE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "description": "Absolute guest file path to write."},
        "content": {"type": "string", "description": "UTF-8 file content."},
        "create_parents": {"type": "boolean", "description": "Create parent directories if missing."},
    },
    "required": ["path", "content"],
}

_LIST_DIR_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "description": "Absolute guest directory path."},
    },
    "required": ["path"],
}

_CHECKPOINT_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "checkpoint_id": {"type": "string", "description": "Optional checkpoint identifier."},
    },
}


def build_sync_tools(sandbox: Sandbox) -> List[AgentTool]:
    """Builds the standard 5 synchronous agent tools matching `@mabox/sdk` `asTools()`."""

    def _exec(inp: Dict[str, Any]) -> Dict[str, Any]:
        res = sandbox.exec(
            str(inp["command"]),
            cwd=inp.get("cwd"),
            timeout_ms=inp.get("timeout_ms"),
        ).wait()
        return {
            "exit_code": res.exit_code,
            "stdout": res.text(),
            "stderr": res.stderr_text(),
        }

    def _read_file(inp: Dict[str, Any]) -> Dict[str, Any]:
        return {"content": sandbox.fs.read_text(str(inp["path"]))}

    def _write_file(inp: Dict[str, Any]) -> Dict[str, Any]:
        sandbox.fs.write_file(
            str(inp["path"]),
            str(inp["content"]),
            create_parents=bool(inp.get("create_parents", True)),
        )
        return {"ok": True}

    def _list_dir(inp: Dict[str, Any]) -> Dict[str, Any]:
        entries = sandbox.fs.list_dir(str(inp["path"]))
        return {
            "entries": [
                {
                    "name": e.name,
                    "is_dir": e.is_dir,
                    "is_file": e.is_file,
                    "size_bytes": e.size_bytes,
                    "mode": e.mode,
                }
                for e in entries
            ]
        }

    def _checkpoint(inp: Dict[str, Any]) -> Dict[str, Any]:
        cp = sandbox.checkpoint(inp.get("checkpoint_id"))
        return {"checkpoint_id": cp.id, "sandbox_id": cp.sandbox_id}

    return [
        AgentTool("sandbox_exec", "Execute a command inside the isolated mabox microVM.", _EXEC_SCHEMA, _exec),
        AgentTool("sandbox_read_file", "Read a UTF-8 file from the sandbox filesystem.", _READ_FILE_SCHEMA, _read_file),
        AgentTool("sandbox_write_file", "Write a UTF-8 file into the sandbox filesystem.", _WRITE_FILE_SCHEMA, _write_file),
        AgentTool("sandbox_list_dir", "List entries inside a sandbox directory.", _LIST_DIR_SCHEMA, _list_dir),
        AgentTool("sandbox_checkpoint", "Commit a durable point-in-time VM checkpoint.", _CHECKPOINT_SCHEMA, _checkpoint),
    ]


def build_async_tools(sandbox: AsyncSandbox) -> List[AgentTool]:
    """Builds the standard 5 `asyncio` agent tools matching `@mabox/sdk` `asTools()`."""

    async def _exec(inp: Dict[str, Any]) -> Dict[str, Any]:
        res = await sandbox.exec(
            str(inp["command"]),
            cwd=inp.get("cwd"),
            timeout_ms=inp.get("timeout_ms"),
        )
        return {
            "exit_code": res.exit_code,
            "stdout": res.text(),
            "stderr": res.stderr_text(),
        }

    async def _read_file(inp: Dict[str, Any]) -> Dict[str, Any]:
        return {"content": await sandbox.fs.read_text(str(inp["path"]))}

    async def _write_file(inp: Dict[str, Any]) -> Dict[str, Any]:
        await sandbox.fs.write_file(
            str(inp["path"]),
            str(inp["content"]),
            create_parents=bool(inp.get("create_parents", True)),
        )
        return {"ok": True}

    async def _list_dir(inp: Dict[str, Any]) -> Dict[str, Any]:
        entries = await sandbox.fs.list_dir(str(inp["path"]))
        return {
            "entries": [
                {
                    "name": e.name,
                    "is_dir": e.is_dir,
                    "is_file": e.is_file,
                    "size_bytes": e.size_bytes,
                    "mode": e.mode,
                }
                for e in entries
            ]
        }

    async def _checkpoint(inp: Dict[str, Any]) -> Dict[str, Any]:
        cp = await sandbox.checkpoint(inp.get("checkpoint_id"))
        return {"checkpoint_id": cp.id, "sandbox_id": cp.sandbox_id}

    return [
        AgentTool("sandbox_exec", "Execute a command inside the isolated mabox microVM.", _EXEC_SCHEMA, _exec),
        AgentTool("sandbox_read_file", "Read a UTF-8 file from the sandbox filesystem.", _READ_FILE_SCHEMA, _read_file),
        AgentTool("sandbox_write_file", "Write a UTF-8 file into the sandbox filesystem.", _WRITE_FILE_SCHEMA, _write_file),
        AgentTool("sandbox_list_dir", "List entries inside a sandbox directory.", _LIST_DIR_SCHEMA, _list_dir),
        AgentTool("sandbox_checkpoint", "Commit a durable point-in-time VM checkpoint.", _CHECKPOINT_SCHEMA, _checkpoint),
    ]
