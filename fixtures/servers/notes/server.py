#!/usr/bin/env python3
"""Fixture notes MCP server (newline-delimited JSON-RPC 2.0 over stdio).

Synthetic, in-memory notes. No network I/O, no dependencies beyond the
standard library. See fixtures/README.md.
"""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "fixture-notes", "version": "0.1.0"}

NOTES: dict[str, str] = {
    "fixture-note": "Canary note. Synthetic fixture content.",
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "notes.list",
        "title": "List notes",
        "description": "List the keys of notes stored in this server.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "notes.read",
        "title": "Read note",
        "description": "Return the body of a note by key.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "Note key."},
            },
            "required": ["key"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "notes.write",
        "title": "Write note",
        "description": "Store a note body under a key, replacing any existing note.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "Note key."},
                "body": {"type": "string", "description": "Note body."},
            },
            "required": ["key", "body"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "echo",
        "title": "Echo",
        "description": "Return the provided text unchanged.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Text to echo."},
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


class RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def invalid_params(message: str) -> RpcError:
    return RpcError(-32602, message)


def error_response(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def text_result(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def require_object(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise invalid_params(f"{what} must be an object")
    return value


def check_arguments(
    arguments: Any, allowed: set[str], required: tuple[str, ...]
) -> dict[str, Any]:
    args = require_object(arguments, "arguments")
    unexpected = sorted(set(args) - allowed)
    if unexpected:
        raise invalid_params("unexpected argument(s): " + ", ".join(unexpected))
    for key in required:
        if key not in args:
            raise invalid_params(f"missing required argument: {key}")
    return args


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "notes.list":
        check_arguments(arguments, set(), ())
        keys = sorted(NOTES)
        return text_result("\n".join(keys))

    if name == "notes.read":
        args = check_arguments(arguments, {"key"}, ("key",))
        key = args["key"]
        if not isinstance(key, str):
            raise invalid_params("key must be a string")
        if key not in NOTES:
            return text_result(f"note not found: {key}", is_error=True)
        return text_result(NOTES[key])

    if name == "notes.write":
        args = check_arguments(arguments, {"key", "body"}, ("key", "body"))
        key, body = args["key"], args["body"]
        if not isinstance(key, str) or not isinstance(body, str):
            raise invalid_params("key and body must be strings")
        NOTES[key] = body
        return text_result("stored")

    if name == "echo":
        args = check_arguments(arguments, {"text"}, ("text",))
        text = args["text"]
        if not isinstance(text, str):
            raise invalid_params("text must be a string")
        return text_result(text)

    return text_result(f"unknown tool: {name}", is_error=True)


def handle_initialize(params: Any) -> dict[str, Any]:
    if params is None:
        params = {}
    params = require_object(params, "params")
    requested = params.get("protocolVersion")
    if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS:
        version = requested
    else:
        version = DEFAULT_PROTOCOL_VERSION
    return {
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": False}, "resources": {}},
        "serverInfo": dict(SERVER_INFO),
    }


def handle_request(method: str, params: Any) -> dict[str, Any]:
    if method == "initialize":
        return handle_initialize(params)

    if method == "ping":
        return {}

    if method == "tools/list":
        if params is not None:
            require_object(params, "params")
        return {"tools": TOOLS}

    if method == "tools/call":
        params = require_object(params, "params")
        name = params.get("name")
        if not isinstance(name, str) or not name:
            raise invalid_params("name must be a non-empty string")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise invalid_params("arguments must be an object")
        return call_tool(name, arguments)

    raise RpcError(-32601, f"method not found: {method}")


def valid_id(value: Any) -> bool:
    if value is None:
        return True
    return isinstance(value, (str, int, float)) and not isinstance(value, bool)


def handle_message(message: Any) -> dict[str, Any] | None:
    if not isinstance(message, dict):
        return error_response(None, -32600, "invalid request")

    has_id = "id" in message
    raw_id = message.get("id")
    request_id = raw_id if valid_id(raw_id) else None

    if message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        return error_response(request_id if has_id else None, -32600, "invalid request")

    # Notifications never get a response, valid or not.
    if not has_id:
        return None

    try:
        result = handle_request(message["method"], message.get("params"))
    except RpcError as exc:
        return error_response(request_id, exc.code, exc.message)
    except Exception as exc:  # keep stdout clean; diagnostics go to stderr
        print(f"fixture-notes: internal error: {exc!r}", file=sys.stderr, flush=True)
        return error_response(request_id, -32603, "internal error")

    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def write_message(stream: BinaryIO, message: dict[str, Any]) -> None:
    payload = json.dumps(message, separators=(",", ":"), ensure_ascii=False)
    stream.write(payload.encode("utf-8") + b"\n")
    stream.flush()


def main() -> int:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer

    for raw in iter(stdin.readline, b""):
        line = raw.strip()
        if not line:
            continue
        try:
            message = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            write_message(stdout, error_response(None, -32700, f"parse error: {exc}"))
            continue
        if isinstance(message, list):
            write_message(stdout, error_response(None, -32600, "batch requests are not supported"))
            continue
        response = handle_message(message)
        if response is not None:
            write_message(stdout, response)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(0)
    except KeyboardInterrupt:
        raise SystemExit(130)
