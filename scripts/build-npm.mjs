import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REPO_URL = "git+https://github.com/Jehudavd/gitwasp.git";
const HOMEPAGE = "https://github.com/Jehudavd/gitwasp";
const SCOPE = "@jehudavd";

const TARGETS = [
  { goOS: "darwin", goArch: "arm64", npmOS: "darwin", npmArch: "arm64", ext: "tar.gz", bin: "gitwasp" },
  { goOS: "darwin", goArch: "amd64", npmOS: "darwin", npmArch: "x64", ext: "tar.gz", bin: "gitwasp" },
  { goOS: "linux", goArch: "arm64", npmOS: "linux", npmArch: "arm64", ext: "tar.gz", bin: "gitwasp" },
  { goOS: "linux", goArch: "amd64", npmOS: "linux", npmArch: "x64", ext: "tar.gz", bin: "gitwasp" },
  { goOS: "windows", goArch: "arm64", npmOS: "win32", npmArch: "arm64", ext: "zip", bin: "gitwasp.exe" },
  { goOS: "windows", goArch: "amd64", npmOS: "win32", npmArch: "x64", ext: "zip", bin: "gitwasp.exe" },
];

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--version" || flag === "--archives-dir" || flag === "--out-dir") {
      args[flag.slice(2)] = argv[++i];
    } else {
      throw new Error(`Unknown argument: ${flag}`);
    }
  }
  if (!args.version || !args["archives-dir"] || !args["out-dir"]) {
    throw new Error("Usage: node scripts/build-npm.mjs --version <semver> --archives-dir <dir> --out-dir <dir>");
  }
  const cleanVersion = args.version.replace(/^v/, "");
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(cleanVersion)) {
    throw new Error(`Invalid SemVer version: ${args.version}`);
  }
  return {
    version: cleanVersion,
    archivesDir: path.resolve(args["archives-dir"]),
    outDir: path.resolve(args["out-dir"]),
  };
}

function loadChecksums(checksumPath) {
  const map = new Map();
  const content = fs.readFileSync(checksumPath, "utf8");
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = line.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (match) {
      map.set(match[2].trim(), match[1].toLowerCase());
    }
  }
  return map;
}

function verifySHA256(filePath, expectedHex) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  const actual = hash.digest("hex");
  if (actual !== expectedHex) {
    throw new Error(`SHA-256 mismatch for ${path.basename(filePath)}: expected ${expectedHex}, got ${actual}`);
  }
}

function extractBinary(archivePath, ext, binName, destBinPath) {
  const tempExtract = fs.mkdtempSync(path.join(path.dirname(destBinPath), ".extract-"));
  try {
    let res;
    if (ext === "tar.gz") {
      res = spawnSync("tar", ["-xzf", archivePath, "-C", tempExtract], { stdio: "inherit" });
    } else if (process.platform === "win32") {
      res = spawnSync(
        "powershell",
        [
          "-NoProfile",
          "-Command",
          `Expand-Archive -LiteralPath '${archivePath.replaceAll("'", "''")}' -DestinationPath '${tempExtract.replaceAll("'", "''")}' -Force`,
        ],
        { stdio: "inherit" }
      );
    } else {
      res = spawnSync("unzip", ["-q", archivePath, "-d", tempExtract], { stdio: "inherit" });
    }
    if (res.status !== 0) {
      throw new Error(`Failed to extract ${archivePath} (exit ${res.status})`);
    }
    const extractedBin = path.join(tempExtract, binName);
    if (!fs.existsSync(extractedBin)) {
      throw new Error(`Expected binary ${binName} not found in ${archivePath}`);
    }
    fs.copyFileSync(extractedBin, destBinPath);
    if (ext === "tar.gz") {
      fs.chmodSync(destBinPath, 0o755);
    }
  } finally {
    fs.rmSync(tempExtract, { recursive: true, force: true });
  }
}

function main() {
  const { version, archivesDir, outDir } = parseArgs(process.argv.slice(2));
  const checksumPath = path.join(archivesDir, "checksums.txt");
  const checksums = loadChecksums(checksumPath);

  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const optionalDependencies = {};

  for (const t of TARGETS) {
    const archiveName = `gitwasp_${version}_${t.goOS}_${t.goArch}.${t.ext}`;
    const archivePath = path.join(archivesDir, archiveName);
    if (!fs.existsSync(archivePath)) {
      throw new Error(`Missing release archive: ${archivePath}`);
    }
    const expectedHash = checksums.get(archiveName);
    if (!expectedHash) {
      throw new Error(`Missing checksum entry for ${archiveName} in checksums.txt`);
    }
    verifySHA256(archivePath, expectedHash);

    const pkgName = `${SCOPE}/gitwasp-${t.npmOS}-${t.npmArch}`;
    const dirName = `gitwasp-${t.npmOS}-${t.npmArch}`;
    const pkgDir = path.join(outDir, dirName);
    const binDir = path.join(pkgDir, "bin");
    fs.mkdirSync(binDir, { recursive: true });

    extractBinary(archivePath, t.ext, t.bin, path.join(binDir, t.bin));
    fs.copyFileSync(path.join(REPO_ROOT, "LICENSE"), path.join(pkgDir, "LICENSE"));
    fs.writeFileSync(
      path.join(pkgDir, "README.md"),
      `# \`${pkgName}\`\n\nPlatform binary package for [\`gitwasp\`](${HOMEPAGE}) (${t.npmOS}/${t.npmArch}). Install the main package instead:\n\n\`\`\`bash\nnpm install -g gitwasp\n\`\`\`\n`,
      "utf8"
    );

    const pkgJson = {
      name: pkgName,
      version,
      description: `Platform binary for gitwasp (${t.npmOS}-${t.npmArch})`,
      license: "MIT",
      os: [t.npmOS],
      cpu: [t.npmArch],
      homepage: HOMEPAGE,
      repository: {
        type: "git",
        url: REPO_URL,
      },
      files: ["bin", "LICENSE", "README.md"],
      preferUnplugged: true,
    };
    fs.writeFileSync(path.join(pkgDir, "package.json"), JSON.stringify(pkgJson, null, 2) + "\n", "utf8");
    optionalDependencies[pkgName] = version;
    console.log(`Prepared ${pkgName}@${version} (SHA-256 verified)`);
  }

  const mainDir = path.join(outDir, "gitwasp");
  fs.mkdirSync(path.join(mainDir, "bin"), { recursive: true });
  fs.copyFileSync(path.join(REPO_ROOT, "npm", "gitwasp", "bin", "gitwasp.js"), path.join(mainDir, "bin", "gitwasp.js"));
  fs.chmodSync(path.join(mainDir, "bin", "gitwasp.js"), 0o755);
  fs.copyFileSync(path.join(REPO_ROOT, "README.md"), path.join(mainDir, "README.md"));
  fs.copyFileSync(path.join(REPO_ROOT, "LICENSE"), path.join(mainDir, "LICENSE"));

  const templatePkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "npm", "gitwasp", "package.json"), "utf8"));
  templatePkg.version = version;
  templatePkg.optionalDependencies = optionalDependencies;

  if (templatePkg.dependencies || (templatePkg.scripts && templatePkg.scripts.postinstall)) {
    throw new Error("Main gitwasp npm package must remain zero-dependency and have no postinstall script");
  }

  fs.writeFileSync(path.join(mainDir, "package.json"), JSON.stringify(templatePkg, null, 2) + "\n", "utf8");
  console.log(`Prepared gitwasp@${version} (zero postinstall, zero dependencies)`);
}

main();
