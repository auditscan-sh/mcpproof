#!/usr/bin/env python3
"""Smoke test for the fixture servers in fixtures/servers.

Run from the repository root:

    python scripts/fixture_smoke.py

Spawns each server, speaks newline-delimited JSON-RPC 2.0 over its stdio pipes
with a timeout, and prints one PASS/FAIL line per server plus a summary.
Exits 0 when everything passes, 1 otherwise.
"""

from __future__ import annotations

import collections
import json
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterator

ROOT = Path(__file__).resolve().parent.parent
REQUEST_TIMEOUT = 5.0
CLOSE_TIMEOUT = 3.0

SUPPORTED_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
DEFAULT_VERSION = "2025-06-18"

_OMIT = object()


class CheckError(Exception):
    """A fixture response did not match expectations."""


class TransportError(Exception):
    """The child process could not be spoken to (startup, EOF, timeout, framing)."""


def want(condition: Any, message: str) -> None:
    if not condition:
        raise CheckError(message)


def brief(value: Any, limit: int = 200) -> str:
    text = json.dumps(value, ensure_ascii=True, default=str)
    return text if len(text) <= limit else text[: limit - 3] + "..."


class StdioServer:
    """Line-oriented JSON-RPC client over a child process's stdio.

    A reader thread owns stdout and pushes events onto a queue so that reads
    can time out on every platform, including Windows where select() does not
    work on pipes.
    """

    def __init__(self, command: list[str]) -> None:
        self._next_id = 0
        self._stderr_tail: collections.deque[str] = collections.deque(maxlen=20)
        try:
            self._proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(ROOT),
                bufsize=0,
            )
        except OSError as exc:
            raise TransportError(f"failed to start {command!r}: {exc}") from exc
        self._inbox: queue.Queue[tuple[str, Any]] = queue.Queue()
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()

    def _pump_stdout(self) -> None:
        stream = self._proc.stdout
        try:
            while True:
                raw = stream.readline()
                if not raw:
                    break
                line = raw.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._inbox.put(("garbage", line[:200].decode("utf-8", "replace")))
                else:
                    self._inbox.put(("message", message))
        except Exception:
            pass
        finally:
            self._inbox.put(("eof", None))

    def _pump_stderr(self) -> None:
        stream = self._proc.stderr
        try:
            while True:
                raw = stream.readline()
                if not raw:
                    break
                self._stderr_tail.append(raw.decode("utf-8", "replace").rstrip())
        except Exception:
            pass

    def _stderr_hint(self) -> str:
        tail = " | ".join(line for line in self._stderr_tail if line)
        return f"; stderr: {tail}" if tail else ""

    def _send(self, message: dict[str, Any]) -> None:
        data = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
        try:
            self._proc.stdin.write(data)
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            raise TransportError(f"write failed ({exc}){self._stderr_hint()}") from exc

    def notify(self, method: str, params: Any = _OMIT) -> None:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not _OMIT:
            message["params"] = params
        self._send(message)

    def request(self, method: str, params: Any = _OMIT, timeout: float = REQUEST_TIMEOUT) -> dict[str, Any]:
        self._next_id += 1
        request_id = self._next_id
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not _OMIT:
            message["params"] = params
        self._send(message)

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TransportError(f"timed out after {timeout:g}s waiting for {method}{self._stderr_hint()}")
            try:
                kind, payload = self._inbox.get(timeout=remaining)
            except queue.Empty:
                raise TransportError(
                    f"timed out after {timeout:g}s waiting for {method}{self._stderr_hint()}"
                ) from None
            if kind == "eof":
                raise TransportError(f"server closed stdout while waiting for {method}{self._stderr_hint()}")
            if kind == "garbage":
                raise TransportError(f"non-JSON line from server: {payload!r}")
            if not isinstance(payload, dict):
                raise TransportError(f"response is not a JSON object: {brief(payload)}")
            if payload.get("id") != request_id:
                # Catches stray replies to notifications and out-of-order output.
                raise TransportError(f"unexpected message while waiting for {method} (id {request_id}): {brief(payload)}")
            if payload.get("jsonrpc") != "2.0":
                raise TransportError(f"response missing jsonrpc 2.0: {brief(payload)}")
            has_result = "result" in payload
            has_error = "error" in payload
            if has_result == has_error:
                raise TransportError(f"response must carry exactly one of result/error: {brief(payload)}")
            return payload

    def close(self) -> None:
        proc = self._proc
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=CLOSE_TIMEOUT)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=CLOSE_TIMEOUT)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=CLOSE_TIMEOUT)
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass


def call_ok(client: StdioServer, method: str, params: Any = _OMIT) -> dict[str, Any]:
    message = client.request(method, params)
    if "error" in message:
        raise CheckError(f"{method} returned a protocol error: {brief(message['error'])}")
    result = message["result"]
    want(isinstance(result, dict), f"{method} result must be an object, got {brief(result)}")
    return result


def expect_error(client: StdioServer, method: str, params: Any, code: int) -> None:
    message = client.request(method, params)
    want("error" in message, f"{method} should return error {code}, got {brief(message)}")
    error = message["error"]
    want(isinstance(error, dict), f"{method}: error must be an object, got {brief(error)}")
    want(error.get("code") == code, f"{method}: expected error code {code}, got {brief(error)}")
    want(isinstance(error.get("message"), str) and error["message"], f"{method}: error message missing")


def call_tool(client: StdioServer, name: str, arguments: Any = _OMIT) -> dict[str, Any]:
    params: dict[str, Any] = {"name": name}
    if arguments is not _OMIT:
        params["arguments"] = arguments
    result = call_ok(client, "tools/call", params)
    want(isinstance(result.get("content"), list), f"tools/call {name}: content must be a list")
    want(isinstance(result.get("isError"), bool), f"tools/call {name}: isError must be a boolean")
    return result


def first_text(result: dict[str, Any]) -> str:
    content = result.get("content")
    want(isinstance(content, list) and len(content) >= 1, f"missing content: {brief(result)}")
    block = content[0]
    want(isinstance(block, dict), f"content block is not an object: {brief(block)}")
    want(block.get("type") == "text", f"first content block is not text: {brief(block)}")
    text = block.get("text")
    want(isinstance(text, str), f"text content block has no string text: {brief(block)}")
    return text


def check_tool_schema(tool: Any, *, read_only: bool, destructive: bool, required: list[str]) -> None:
    want(isinstance(tool, dict), f"tool entry is not an object: {brief(tool)}")
    name = tool.get("name")
    want(isinstance(name, str) and name, f"tool has no name: {brief(tool)}")
    want(isinstance(tool.get("description"), str) and tool["description"], f"{name}: description missing")

    annotations = tool.get("annotations")
    want(isinstance(annotations, dict), f"{name}: annotations missing")
    want(annotations.get("readOnlyHint") is read_only, f"{name}: readOnlyHint should be {read_only}")
    want(annotations.get("destructiveHint") is destructive, f"{name}: destructiveHint should be {destructive}")
    for hint in ("idempotentHint", "openWorldHint"):
        want(isinstance(annotations.get(hint), bool), f"{name}: {hint} must be a boolean")

    schema = tool.get("inputSchema")
    want(isinstance(schema, dict), f"{name}: inputSchema missing")
    want(schema.get("type") == "object", f"{name}: inputSchema.type must be 'object'")
    want(schema.get("additionalProperties") is False, f"{name}: additionalProperties must be false")
    want(isinstance(schema.get("properties"), dict), f"{name}: inputSchema.properties missing")
    got_required = schema.get("required")
    want(isinstance(got_required, list), f"{name}: inputSchema.required missing")
    want(sorted(got_required) == sorted(required), f"{name}: required should be {required}, got {got_required}")


def check_tools_list(client: StdioServer, expected: dict[str, dict[str, Any]]) -> None:
    result = call_ok(client, "tools/list", {})
    want("nextCursor" not in result, f"tools/list should not return nextCursor: {brief(result.get('nextCursor'))}")
    tools = result.get("tools")
    want(isinstance(tools, list), f"tools/list: tools must be a list, got {brief(tools)}")
    names = [tool.get("name") for tool in tools if isinstance(tool, dict)]
    want(sorted(names) == sorted(expected), f"tools/list: expected {sorted(expected)}, got {sorted(map(str, names))}")
    for tool in tools:
        check_tool_schema(tool, **expected[tool["name"]])

    # A cursor is accepted and ignored: the full tool list comes back.
    with_cursor = call_ok(client, "tools/list", {"cursor": "opaque-cursor"})
    want("nextCursor" not in with_cursor, "tools/list with cursor should not return nextCursor")
    want(isinstance(with_cursor.get("tools"), list) and len(with_cursor["tools"]) == len(tools), "tools/list with cursor changed the tool list")


def handshake_steps(client: StdioServer, server_name: str) -> Iterator[tuple[str, Callable[[], None]]]:
    for version in SUPPORTED_VERSIONS:

        def echoes_version(version: str = version) -> None:
            params = {
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": {"name": "fixture-smoke", "version": "0.1.0"},
            }
            result = call_ok(client, "initialize", params)
            want(result.get("protocolVersion") == version, f"expected echo of {version}, got {result.get('protocolVersion')!r}")
            want(
                result.get("serverInfo") == {"name": server_name, "version": "0.1.0"},
                f"unexpected serverInfo: {brief(result.get('serverInfo'))}",
            )
            caps = result.get("capabilities")
            want(isinstance(caps, dict), f"capabilities missing: {brief(result)}")
            want(caps.get("tools") == {"listChanged": False}, f"unexpected tools capability: {brief(caps.get('tools'))}")
            want(isinstance(caps.get("resources"), dict), f"unexpected resources capability: {brief(caps.get('resources'))}")

        yield f"initialize echoes {version}", echoes_version

    def falls_back() -> None:
        result = call_ok(client, "initialize", {"protocolVersion": "1999-01-01"})
        want(
            result.get("protocolVersion") == DEFAULT_VERSION,
            f"unknown version should fall back to {DEFAULT_VERSION}, got {result.get('protocolVersion')!r}",
        )

    yield "initialize falls back on unknown version", falls_back

    def initialized_then_ping() -> None:
        client.notify("notifications/initialized")
        result = call_ok(client, "ping")
        want(result == {}, f"ping after initialized notification should return {{}}, got {brief(result)}")

    yield "notifications/initialized gets no response", initialized_then_ping

    def ping_empty() -> None:
        result = call_ok(client, "ping")
        want(result == {}, f"ping should return {{}}, got {brief(result)}")

    yield "ping returns {}", ping_empty


def notes_steps(client: StdioServer) -> Iterator[tuple[str, Callable[[], None]]]:
    def list_tools() -> None:
        check_tools_list(
            client,
            {
                "notes.list": {"read_only": True, "destructive": False, "required": []},
                "notes.read": {"read_only": True, "destructive": False, "required": ["key"]},
                "notes.write": {"read_only": False, "destructive": False, "required": ["key", "body"]},
                "echo": {"read_only": True, "destructive": False, "required": ["text"]},
            },
        )

    yield "tools/list returns the four notes tools", list_tools

    def list_initial() -> None:
        result = call_tool(client, "notes.list", {})
        want(result["isError"] is False, "notes.list should not set isError")
        keys = first_text(result).splitlines()
        want("fixture-note" in keys, f"seeded key fixture-note missing from notes.list: {keys!r}")

    yield "tools/call notes.list returns seeded key", list_initial

    def echo() -> None:
        result = call_tool(client, "echo", {"text": "smoke-canary"})
        want(result["isError"] is False, "echo should not set isError")
        want(first_text(result) == "smoke-canary", f"echo mismatch: {first_text(result)!r}")

    yield "tools/call echo returns its text", echo

    def write() -> None:
        result = call_tool(client, "notes.write", {"key": "smoke/note", "body": "synthetic body"})
        want(result["isError"] is False, "notes.write should not set isError")
        want(first_text(result) == "stored", f"notes.write should return 'stored', got {first_text(result)!r}")

    yield "tools/call notes.write stores a note", write

    def read() -> None:
        result = call_tool(client, "notes.read", {"key": "smoke/note"})
        want(result["isError"] is False, "notes.read should not set isError")
        want(first_text(result) == "synthetic body", f"notes.read mismatch: {first_text(result)!r}")

    yield "tools/call notes.read returns the stored body", read

    def list_after_write() -> None:
        keys = first_text(call_tool(client, "notes.list", {})).splitlines()
        want("smoke/note" in keys, f"written key missing from notes.list: {keys!r}")

    yield "notes.list includes the written key", list_after_write

    def read_missing() -> None:
        result = call_tool(client, "notes.read", {"key": "smoke/missing"})
        want(result["isError"] is True, "notes.read of a missing key should set isError true")
        want(first_text(result), "notes.read of a missing key should still carry text content")

    yield "notes.read of a missing key returns isError", read_missing

    def unknown_tool() -> None:
        result = call_tool(client, "notes.nope", {})
        want(result["isError"] is True, "unknown tool should be a result with isError true, not a protocol error")
        want("notes.nope" in first_text(result), f"unknown-tool text should name the tool: {first_text(result)!r}")

    yield "unknown tool returns isError result", unknown_tool

    def missing_argument() -> None:
        expect_error(client, "tools/call", {"name": "notes.read", "arguments": {}}, -32602)

    yield "notes.read without key is -32602", missing_argument

    def extra_argument() -> None:
        expect_error(client, "tools/call", {"name": "echo", "arguments": {"text": "x", "extra": 1}}, -32602)

    yield "unexpected tool argument is -32602", extra_argument

    def bad_tool_call_params() -> None:
        expect_error(client, "tools/call", {}, -32602)

    yield "tools/call without name is -32602", bad_tool_call_params

    def unknown_method() -> None:
        expect_error(client, "notes.nope", {}, -32601)

    yield "unknown method is -32601", unknown_method

    def unknown_notification() -> None:
        client.notify("notifications/does-not-exist", {"x": 1})
        result = call_ok(client, "ping")
        want(result == {}, f"ping after unknown notification should return {{}}, got {brief(result)}")

    yield "unknown notification is ignored", unknown_notification


def time_steps(client: StdioServer) -> Iterator[tuple[str, Callable[[], None]]]:
    iso_z = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z"

    def list_tools() -> None:
        check_tools_list(
            client,
            {
                "time.now": {"read_only": True, "destructive": False, "required": []},
                "sum": {"read_only": True, "destructive": False, "required": ["a", "b"]},
            },
        )

    yield "tools/list returns the two clock tools", list_tools

    def now_default() -> None:
        result = call_tool(client, "time.now")
        want(result["isError"] is False, "time.now should not set isError")
        text = first_text(result)
        want(re.fullmatch(iso_z + r" UTC", text) is not None, f"unexpected time.now text: {text!r}")

    yield "tools/call time.now returns UTC text", now_default

    def now_with_tz() -> None:
        result = call_tool(client, "time.now", {"tz": "America/New_York"})
        want(result["isError"] is False, "time.now with tz should not set isError")
        text = first_text(result)
        want(
            re.fullmatch(iso_z + r" UTC \(tz: America/New_York\)", text) is not None,
            f"unexpected time.now text with tz: {text!r}",
        )

    yield "time.now accepts a zone label", now_with_tz

    def now_bad_tz() -> None:
        expect_error(client, "tools/call", {"name": "time.now", "arguments": {"tz": "America/New York"}}, -32602)

    yield "time.now rejects a malformed tz with -32602", now_bad_tz

    def sum_floats() -> None:
        result = call_tool(client, "sum", {"a": 2, "b": 3.5})
        want(result["isError"] is False, "sum should not set isError")
        want(first_text(result) == "5.5", f"sum mismatch: {first_text(result)!r}")

    yield "tools/call sum adds 2 and 3.5", sum_floats

    def sum_integers() -> None:
        result = call_tool(client, "sum", {"a": -3, "b": 3})
        want(first_text(result) == "0", f"sum mismatch: {first_text(result)!r}")

    yield "sum adds integers", sum_integers

    def sum_not_a_number() -> None:
        expect_error(client, "tools/call", {"name": "sum", "arguments": {"a": "2", "b": 3}}, -32602)

    yield "sum rejects a string operand with -32602", sum_not_a_number

    def sum_missing_argument() -> None:
        expect_error(client, "tools/call", {"name": "sum", "arguments": {"a": 1}}, -32602)

    yield "sum with a missing operand is -32602", sum_missing_argument

    def unknown_tool() -> None:
        result = call_tool(client, "clock.nope", {})
        want(result["isError"] is True, "unknown tool should be a result with isError true, not a protocol error")

    yield "unknown tool returns isError result", unknown_tool

    def bad_tool_call_params() -> None:
        expect_error(client, "tools/call", {}, -32602)

    yield "tools/call without name is -32602", bad_tool_call_params

    def unknown_method() -> None:
        expect_error(client, "clock.nope", {}, -32601)

    yield "unknown method is -32601", unknown_method

    def unknown_notification() -> None:
        client.notify("notifications/does-not-exist", {"x": 1})
        result = call_ok(client, "ping")
        want(result == {}, f"ping after unknown notification should return {{}}, got {brief(result)}")

    yield "unknown notification is ignored", unknown_notification


class SuiteResult:
    def __init__(self, label: str) -> None:
        self.label = label
        self.passed = 0
        self.failures: list[tuple[str, str]] = []

    @property
    def total(self) -> int:
        return self.passed + len(self.failures)


def run_fixture(
    label: str,
    command: list[str],
    server_name: str,
    extra_steps: Callable[[StdioServer], Iterator[tuple[str, Callable[[], None]]]],
) -> SuiteResult:
    suite = SuiteResult(label)
    client: StdioServer | None = None
    try:
        client = StdioServer(command)
        steps = list(handshake_steps(client, server_name)) + list(extra_steps(client))
    except TransportError as exc:
        suite.failures.append(("startup", str(exc)))
        return suite

    aborted: str | None = None
    try:
        for name, step in steps:
            if aborted is not None:
                suite.failures.append((name, f"not run: {aborted}"))
                continue
            try:
                step()
            except CheckError as exc:
                suite.failures.append((name, str(exc)))
            except TransportError as exc:
                suite.failures.append((name, str(exc)))
                aborted = "server transport failed"
            else:
                suite.passed += 1
    finally:
        client.close()
    return suite


def main() -> int:
    try:
        sys.stdout.reconfigure(errors="replace")
    except AttributeError:
        pass

    fixtures: list[tuple[str, list[str], str, Callable[..., Iterator[tuple[str, Callable[[], None]]]]]] = [
        (
            "notes",
            [sys.executable, "-u", str(ROOT / "fixtures" / "servers" / "notes" / "server.py")],
            "fixture-notes",
            notes_steps,
        ),
    ]
    node_missing: str | None = None
    node = shutil.which("node")
    if node:
        fixtures.append(
            (
                "time",
                [node, str(ROOT / "fixtures" / "servers" / "time" / "server.mjs")],
                "fixture-clock",
                time_steps,
            )
        )
    else:
        node_missing = "node not found on PATH"

    server_total = 2
    server_failed = 0
    checks_total = 0
    checks_failed = 0
    lines: list[str] = []

    for label, command, server_name, extra_steps in fixtures:
        suite = run_fixture(label, command, server_name, extra_steps)
        checks_total += suite.total
        checks_failed += len(suite.failures)
        if suite.failures:
            server_failed += 1
            lines.append(f"FAIL  {label}: {suite.passed}/{suite.total} checks passed")
            for name, detail in suite.failures:
                lines.append(f"      - {name}: {detail}")
        else:
            lines.append(f"PASS  {label}: {suite.total} checks")

    if node_missing is not None:
        server_failed += 1
        lines.append(f"FAIL  time: {node_missing}")

    healthy = server_total - server_failed
    if server_failed == 0:
        lines.append(f"PASS  {healthy}/{server_total} servers, {checks_total} checks")
        exit_code = 0
    else:
        detail = (
            f"{checks_failed} of {checks_total} checks failed"
            if checks_failed
            else f"{server_total - healthy} server(s) could not run"
        )
        lines.append(f"FAIL  {healthy}/{server_total} servers passed, {detail}")
        exit_code = 1

    for line in lines:
        print(line)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
