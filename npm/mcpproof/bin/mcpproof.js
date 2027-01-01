#!/usr/bin/env node
"use strict";

const { spawn } = require("node:child_process");
const os = require("node:os");
const { resolveBinary } = require("../lib/platform.js");

let binary;
try {
  binary = resolveBinary();
} catch (err) {
  console.error(`mcpproof: ${err.message}`);
  process.exit(1);
}

let child;
try {
  child = spawn(binary, process.argv.slice(2), { stdio: "inherit" });
} catch (err) {
  console.error(`mcpproof: ${err.message}`);
  process.exit(1);
}

child.on("error", (err) => {
  console.error(`mcpproof: ${err.message}`);
  process.exit(1);
});

const signals = ["SIGINT", "SIGTERM"];
if (process.platform !== "win32") {
  signals.push("SIGHUP");
}
for (const signal of signals) {
  process.on(signal, () => {
    if (child.exitCode !== null || child.signalCode !== null) {
      return;
    }
    try {
      child.kill(signal);
    } catch (err) {
      // The child exited before the signal could be forwarded.
    }
  });
}

child.on("exit", (code, signal) => {
  if (code !== null) {
    process.exit(code);
  }
  if (signal) {
    const number = os.constants.signals[signal] || 0;
    process.exit(number ? 128 + number : 1);
  }
  process.exit(0);
});
