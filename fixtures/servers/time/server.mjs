#!/usr/bin/env node
// Fixture clock MCP server (newline-delimited JSON-RPC 2.0 over stdio).
// Synthetic, no dependencies, no network I/O. See fixtures/README.md.

import readline from "node:readline";

const SUPPORTED_PROTOCOL_VERSIONS = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const DEFAULT_PROTOCOL_VERSION = "2025-06-18";
const SERVER_INFO = { name: "fixture-clock", version: "0.1.0" };
const TZ_PATTERN = /^[A-Za-z_/]+$/;

const TOOLS = [
  {
    name: "time.now",
    title: "Current time",
    description: "Return the current UTC time, optionally labelled with a requested time zone.",
    inputSchema: {
      type: "object",
      properties: {
        tz: { type: "string", description: "Optional zone label matching /^[A-Za-z_\\/]+$/. Not converted." },
      },
      required: [],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "sum",
    title: "Sum two numbers",
    description: "Add two finite numbers and return the sum as text.",
    inputSchema: {
      type: "object",
      properties: {
        a: { type: "number", description: "First addend." },
        b: { type: "number", description: "Second addend." },
      },
      required: ["a", "b"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

class RpcError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function invalidParams(message) {
  return new RpcError(-32602, message);
}

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isValidId(value) {
  return value === null || typeof value === "string" || (typeof value === "number" && Number.isFinite(value));
}

function errorResponse(id, code, message) {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

function textResult(text, isError = false) {
  return { content: [{ type: "text", text }], isError };
}

function requireObject(value, what) {
  if (!isPlainObject(value)) {
    throw invalidParams(`${what} must be an object`);
  }
  return value;
}

function checkArguments(arguments_, allowed, required) {
  const args = requireObject(arguments_, "arguments");
  const unexpected = Object.keys(args).filter((key) => !allowed.includes(key));
  if (unexpected.length > 0) {
    throw invalidParams(`unexpected argument(s): ${unexpected.sort().join(", ")}`);
  }
  for (const key of required) {
    if (!Object.hasOwn(args, key)) {
      throw invalidParams(`missing required argument: ${key}`);
    }
  }
  return args;
}

function callTool(name, args) {
  if (name === "time.now") {
    const parsed = checkArguments(args, ["tz"], []);
    let text = `${new Date().toISOString()} UTC`;
    if (Object.hasOwn(parsed, "tz")) {
      if (typeof parsed.tz !== "string" || !TZ_PATTERN.test(parsed.tz)) {
        throw invalidParams("tz must be a string matching /^[A-Za-z_\\/]+$/");
      }
      text += ` (tz: ${parsed.tz})`;
    }
    return textResult(text);
  }

  if (name === "sum") {
    const parsed = checkArguments(args, ["a", "b"], ["a", "b"]);
    const { a, b } = parsed;
    if (typeof a !== "number" || !Number.isFinite(a) || typeof b !== "number" || !Number.isFinite(b)) {
      throw invalidParams("a and b must be finite numbers");
    }
    return textResult(String(a + b));
  }

  return textResult(`unknown tool: ${name}`, true);
}

function handleInitialize(params) {
  const parsed = params === undefined || params === null ? {} : requireObject(params, "params");
  const requested = parsed.protocolVersion;
  const version =
    typeof requested === "string" && SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
      ? requested
      : DEFAULT_PROTOCOL_VERSION;
  return {
    protocolVersion: version,
    capabilities: { tools: { listChanged: false }, resources: {} },
    serverInfo: { ...SERVER_INFO },
  };
}

function handleRequest(method, params) {
  if (method === "initialize") {
    return handleInitialize(params);
  }
  if (method === "ping") {
    return {};
  }
  if (method === "tools/list") {
    if (params !== undefined && params !== null) {
      requireObject(params, "params");
    }
    return { tools: TOOLS };
  }
  if (method === "tools/call") {
    const parsed = requireObject(params, "params");
    const { name } = parsed;
    if (typeof name !== "string" || name.length === 0) {
      throw invalidParams("name must be a non-empty string");
    }
    let args = parsed.arguments;
    if (args === undefined || args === null) {
      args = {};
    }
    if (!isPlainObject(args)) {
      throw invalidParams("arguments must be an object");
    }
    return callTool(name, args);
  }
  throw new RpcError(-32601, `method not found: ${method}`);
}

function handleMessage(message) {
  if (!isPlainObject(message)) {
    return errorResponse(null, -32600, "invalid request");
  }
  const hasId = Object.hasOwn(message, "id");
  const requestId = hasId && isValidId(message.id) ? message.id : null;

  if (message.jsonrpc !== "2.0" || typeof message.method !== "string") {
    return errorResponse(hasId ? requestId : null, -32600, "invalid request");
  }

  // Notifications never get a response, valid or not.
  if (!hasId) {
    return null;
  }

  try {
    const result = handleRequest(message.method, message.params);
    return { jsonrpc: "2.0", id: requestId, result };
  } catch (error) {
    if (error instanceof RpcError) {
      return errorResponse(requestId, error.code, error.message);
    }
    process.stderr.write(`fixture-clock: internal error: ${error && error.stack ? error.stack : error}\n`);
    return errorResponse(requestId, -32603, "internal error");
  }
}

function writeMessage(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

process.stdout.on("error", (error) => {
  if (error && error.code === "EPIPE") {
    process.exit(0);
  }
  throw error;
});

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (trimmed.length === 0) {
    return;
  }
  let message;
  try {
    message = JSON.parse(trimmed);
  } catch (error) {
    writeMessage(errorResponse(null, -32700, `parse error: ${error.message}`));
    return;
  }
  if (Array.isArray(message)) {
    writeMessage(errorResponse(null, -32600, "batch requests are not supported"));
    return;
  }
  const response = handleMessage(message);
  if (response !== null) {
    writeMessage(response);
  }
});
