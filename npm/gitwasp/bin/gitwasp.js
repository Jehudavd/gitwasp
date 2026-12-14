#!/usr/bin/env node
"use strict";

const { spawnSync } = require("child_process");

const PLATFORMS = {
  "darwin-arm64": { pkg: "@jehudavd/gitwasp-darwin-arm64", bin: "gitwasp" },
  "darwin-x64": { pkg: "@jehudavd/gitwasp-darwin-x64", bin: "gitwasp" },
  "linux-arm64": { pkg: "@jehudavd/gitwasp-linux-arm64", bin: "gitwasp" },
  "linux-x64": { pkg: "@jehudavd/gitwasp-linux-x64", bin: "gitwasp" },
  "win32-arm64": { pkg: "@jehudavd/gitwasp-win32-arm64", bin: "gitwasp.exe" },
  "win32-x64": { pkg: "@jehudavd/gitwasp-win32-x64", bin: "gitwasp.exe" },
};

const key = `${process.platform}-${process.arch}`;
const target = PLATFORMS[key];

if (!target) {
  console.error(
    `gitwasp: unsupported platform "${key}". Supported: ${Object.keys(PLATFORMS).join(", ")}.\n` +
      "You can install from source via: go install github.com/Jehudavd/gitwasp/cmd/gitwasp@latest"
  );
  process.exit(1);
}

let binPath;
try {
  binPath = require.resolve(`${target.pkg}/bin/${target.bin}`);
} catch {
  console.error(
    `gitwasp: platform binary package "${target.pkg}" is not installed.\n` +
      "Avoid --no-optional / --omit=optional when installing, or download a prebuilt binary from:\n" +
      "https://github.com/Jehudavd/gitwasp/releases"
  );
  process.exit(1);
}

const result = spawnSync(binPath, process.argv.slice(2), {
  stdio: "inherit",
});

if (result.error) {
  console.error(`gitwasp: failed to launch binary "${binPath}": ${result.error.message}`);
  process.exit(1);
}

if (result.signal) {
  process.kill(process.pid, result.signal);
}

process.exit(result.status === null ? 1 : result.status);
