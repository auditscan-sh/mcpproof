"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const pkg = require("../package.json");
const { TARGETS, targetKey, packageFor, resolveBinary } = require("../lib/platform.js");

function copyFile(from, to, mode) {
  fs.mkdirSync(path.dirname(to), { recursive: true });
  fs.copyFileSync(from, to);
  if (mode !== undefined && process.platform !== "win32") {
    fs.chmodSync(to, mode);
  }
}

function stagePackage(root) {
  const pkgRoot = path.join(root, "node_modules", ...pkg.name.split("/"));
  copyFile(path.join(__dirname, "..", "package.json"), path.join(pkgRoot, "package.json"));
  copyFile(path.join(__dirname, "..", "bin", "mcpproof.js"), path.join(pkgRoot, "bin", "mcpproof.js"), 0o755);
  copyFile(path.join(__dirname, "..", "lib", "platform.js"), path.join(pkgRoot, "lib", "platform.js"));
  return pkgRoot;
}

function stagePlatform(root, target, binaryContent) {
  const platformRoot = path.join(root, "node_modules", "@auditscan-sh", path.basename(target.packageName));
  fs.mkdirSync(path.join(platformRoot, "bin"), { recursive: true });
  fs.writeFileSync(path.join(platformRoot, "package.json"), JSON.stringify({ name: target.packageName }) + "\n");
  const fakeBinary = path.join(platformRoot, "bin", target.binary);
  if (binaryContent) {
    fs.writeFileSync(fakeBinary, binaryContent);
  } else {
    fs.copyFileSync(process.execPath, fakeBinary);
  }
  if (process.platform !== "win32") {
    fs.chmodSync(fakeBinary, 0o755);
  }
  return fakeBinary;
}

test("targets cover the supported platform packages", () => {
  assert.deepEqual(Object.keys(TARGETS).sort(), [
    "darwin-arm64",
    "darwin-x64",
    "linux-arm64",
    "linux-x64",
    "win32-x64"
  ]);
  assert.equal(targetKey("linux", "x64"), "linux-x64");
  assert.equal(packageFor("win32", "x64").binary, "mcpproof.exe");
  assert.equal(packageFor("linux", "arm64").packageName, "@auditscan-sh/mcpproof-linux-arm64");
  assert.equal(packageFor("freebsd", "x64"), null);
});

test("optionalDependencies match the supported target packages", () => {
  assert.equal(pkg.name, "@auditscan-sh/mcpproof");
  const expected = Object.fromEntries(
    Object.values(TARGETS).map((target) => [target.packageName, pkg.version])
  );
  assert.deepEqual(pkg.optionalDependencies, expected);
});

test("release workflow builds every supported target", () => {
  const workflow = fs.readFileSync(
    path.join(__dirname, "..", "..", "..", ".github", "workflows", "release.yml"),
    "utf8"
  );
  for (const key of Object.keys(TARGETS)) {
    assert.match(workflow, new RegExp(`^\\s*"${key} `, "m"), `release workflow is missing ${key}`);
  }
});

test("resolveBinary finds the platform binary beside the package manifest", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcpproof-resolve-"));
  try {
    const manifest = path.join(root, "package.json");
    fs.writeFileSync(manifest, "{}\n");
    const binary = path.join(root, "bin", "mcpproof.exe");
    copyFile(process.execPath, binary, 0o755);
    const requested = [];
    const resolved = resolveBinary({
      platform: "win32",
      arch: "x64",
      resolve: (specifier) => {
        requested.push(specifier);
        return manifest;
      }
    });
    assert.deepEqual(requested, ["@auditscan-sh/mcpproof-win32-x64/package.json"]);
    assert.equal(resolved, binary);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("resolveBinary rejects unsupported platforms, missing packages and missing binaries", () => {
  assert.throws(
    () => resolveBinary({ platform: "freebsd", arch: "x64" }),
    /unsupported platform freebsd-x64/
  );
  assert.throws(
    () => resolveBinary({
      platform: "linux",
      arch: "x64",
      resolve: () => {
        throw new Error("not found");
      }
    }),
    /missing optional package @auditscan-sh\/mcpproof-linux-x64/
  );

  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcpproof-resolve-missing-"));
  try {
    const manifest = path.join(root, "package.json");
    fs.writeFileSync(manifest, "{}\n");
    assert.throws(
      () => resolveBinary({ platform: "win32", arch: "x64", resolve: () => manifest }),
      /missing platform binary/
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("resolveBinary rejects a non-executable binary on POSIX", { skip: process.platform === "win32" }, () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcpproof-resolve-mode-"));
  try {
    const manifest = path.join(root, "package.json");
    fs.writeFileSync(manifest, "{}\n");
    const binary = path.join(root, "bin", "mcpproof");
    copyFile(process.execPath, binary, 0o644);
    assert.throws(
      () => resolveBinary({ platform: "linux", arch: "x64", resolve: () => manifest }),
      /not executable/
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("shim reports a missing platform package", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcpproof-shim-missing-"));
  const pkgRoot = stagePackage(root);
  try {
    const result = spawnSync(process.execPath, [path.join(pkgRoot, "bin", "mcpproof.js"), "--help"], {
      encoding: "utf8"
    });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /mcpproof: (unsupported platform|missing optional package)/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("shim runs the platform binary and forwards its exit code", () => {
  const target = packageFor();
  assert.ok(target, `unsupported test platform ${targetKey()}`);

  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcpproof-shim-ok-"));
  try {
    const pkgRoot = stagePackage(root);
    stagePlatform(root, target);

    const result = spawnSync(process.execPath, [path.join(pkgRoot, "bin", "mcpproof.js"), "-e", "process.stdout.write('shim-ok'); process.exit(7)"], {
      encoding: "utf8"
    });
    assert.equal(result.status, 7);
    assert.equal(result.stdout, "shim-ok");
    assert.equal(result.stderr, "");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("shim reports a binary that cannot be spawned", () => {
  const target = packageFor();
  assert.ok(target, `unsupported test platform ${targetKey()}`);

  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcpproof-shim-error-"));
  try {
    const pkgRoot = stagePackage(root);
    const platformRoot = path.join(root, "node_modules", "@auditscan-sh", path.basename(target.packageName));
    fs.mkdirSync(path.join(platformRoot, "bin"), { recursive: true });
    fs.writeFileSync(path.join(platformRoot, "package.json"), JSON.stringify({ name: target.packageName }) + "\n");
    fs.mkdirSync(path.join(platformRoot, "bin", target.binary));

    const result = spawnSync(process.execPath, [path.join(pkgRoot, "bin", "mcpproof.js"), "--help"], {
      encoding: "utf8"
    });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /^mcpproof: /);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("shim forwards termination signals to the child", { skip: process.platform === "win32" }, async () => {
  const target = packageFor();
  assert.ok(target, `unsupported test platform ${targetKey()}`);

  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcpproof-shim-signal-"));
  try {
    const pkgRoot = stagePackage(root);
    stagePlatform(root, target);
    const child = spawn(process.execPath, [
      path.join(pkgRoot, "bin", "mcpproof.js"),
      "-e",
      "setTimeout(() => {}, 30000)"
    ]);
    try {
      await new Promise((resolve) => setTimeout(resolve, 300));
      const exited = new Promise((resolve) => child.once("exit", (code, signal) => resolve({ code, signal })));
      child.kill("SIGTERM");
      const result = await exited;
      assert.equal(result.code, 143);
    } finally {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill("SIGKILL");
      }
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
