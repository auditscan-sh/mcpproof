"use strict";

const fs = require("node:fs");
const path = require("node:path");

const TARGETS = Object.freeze({
  "linux-x64": Object.freeze({ packageName: "@auditscan-sh/mcpproof-linux-x64", binary: "mcpproof" }),
  "linux-arm64": Object.freeze({ packageName: "@auditscan-sh/mcpproof-linux-arm64", binary: "mcpproof" }),
  "darwin-x64": Object.freeze({ packageName: "@auditscan-sh/mcpproof-darwin-x64", binary: "mcpproof" }),
  "darwin-arm64": Object.freeze({ packageName: "@auditscan-sh/mcpproof-darwin-arm64", binary: "mcpproof" }),
  "win32-x64": Object.freeze({ packageName: "@auditscan-sh/mcpproof-win32-x64", binary: "mcpproof.exe" })
});

function targetKey(platform = process.platform, arch = process.arch) {
  return `${platform}-${arch}`;
}

function packageFor(platform = process.platform, arch = process.arch) {
  return TARGETS[targetKey(platform, arch)] || null;
}

function resolveBinary(options = {}) {
  const platform = options.platform === undefined ? process.platform : options.platform;
  const arch = options.arch === undefined ? process.arch : options.arch;
  const target = packageFor(platform, arch);
  if (!target) {
    throw new Error(`unsupported platform ${targetKey(platform, arch)}; supported: ${Object.keys(TARGETS).join(", ")}`);
  }

  const resolve = options.resolve || ((specifier) => require.resolve(specifier));
  let manifest;
  try {
    manifest = resolve(`${target.packageName}/package.json`);
  } catch (err) {
    throw new Error(`missing optional package ${target.packageName}; reinstall mcpproof with optional dependencies enabled`);
  }

  const binary = path.join(path.dirname(manifest), "bin", target.binary);
  if (!fs.existsSync(binary)) {
    throw new Error(`missing platform binary ${binary}; reinstall mcpproof`);
  }
  if (platform !== "win32") {
    try {
      fs.accessSync(binary, fs.constants.X_OK);
    } catch (err) {
      throw new Error(`platform binary is not executable: ${binary}; reinstall mcpproof`);
    }
  }
  return binary;
}

module.exports = { TARGETS, targetKey, packageFor, resolveBinary };
