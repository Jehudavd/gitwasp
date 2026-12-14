import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const ORDER = [
  "gitwasp-darwin-arm64",
  "gitwasp-darwin-x64",
  "gitwasp-linux-arm64",
  "gitwasp-linux-x64",
  "gitwasp-win32-arm64",
  "gitwasp-win32-x64",
  "gitwasp",
];

function parseArgs(argv) {
  const args = { dryRun: false };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--packages-dir" || flag === "--version") {
      args[flag.slice(2)] = argv[++i];
    } else if (flag === "--dry-run") {
      args.dryRun = true;
    } else {
      throw new Error(`Unknown argument: ${flag}`);
    }
  }
  if (!args["packages-dir"] || !args.version) {
    throw new Error("Usage: node scripts/publish-npm.mjs --packages-dir <dir> --version <semver> [--dry-run]");
  }
  return {
    packagesDir: path.resolve(args["packages-dir"]),
    version: args.version.replace(/^v/, ""),
    dryRun: args.dryRun,
  };
}

function runNpm(args, cwd) {
  return spawnSync("npm", args, {
    cwd,
    encoding: "utf8",
    shell: process.platform === "win32",
  });
}

function isAlreadyPublished(pkgName, version) {
  const res = runNpm(["view", `${pkgName}@${version}`, "version"], process.cwd());
  return res.status === 0 && res.stdout.trim() === version;
}

function main() {
  const { packagesDir, version, dryRun } = parseArgs(process.argv.slice(2));

  for (const dirName of ORDER) {
    const pkgDir = path.join(packagesDir, dirName);
    const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
    const pkgName = pkgJson.name;

    if (!dryRun && isAlreadyPublished(pkgName, version)) {
      console.log(`Skipping ${pkgName}@${version} (already published)`);
      continue;
    }

    const publishArgs = ["publish", "--access", "public", "--provenance"];
    if (dryRun) {
      publishArgs.push("--dry-run");
    }
    console.log(`Publishing ${pkgName}@${version}${dryRun ? " (dry-run)" : ""}...`);
    const res = spawnSync("npm", publishArgs, {
      cwd: pkgDir,
      stdio: "inherit",
      shell: process.platform === "win32",
    });
    if (res.status !== 0) {
      throw new Error(`Failed to publish ${pkgName}@${version} (exit ${res.status})`);
    }
  }
}

main();
