package scanner

import (
	"strings"

	"github.com/Jehudavd/gitwasp/internal/model"
)

// RuleSpec documents a detection rule for `gitwasp rules`, `gitwasp explain`, and HTML reports.
type RuleSpec struct {
	ID              string         `json:"id"`
	Family          string         `json:"family"`
	Title           string         `json:"title"`
	DefaultSeverity model.Severity `json:"default_severity"`
	Targets         string         `json:"targets"`
	Summary         string         `json:"summary"`
	WhyDangerous    string         `json:"why_dangerous"`
	Remediation     string         `json:"remediation"`
	References      []string       `json:"references,omitempty"`
}

var ruleCatalog = []RuleSpec{
	{
		ID:              "IDE-001",
		Family:          "IDE",
		Title:           "VS Code Auto-Execution Task (folderOpen)",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".vscode/tasks.json",
		Summary:         "Flags tasks configured with runOptions.runOn set to folderOpen, escalating when reveal is never or shell/network commands appear.",
		WhyDangerous:    "Opening a folder and clicking Workspace Trust immediately executes folderOpen tasks before you run any build or dev command.",
		Remediation:     "Remove runOn: folderOpen from untrusted tasks, review every command and OS-specific override, and keep untrusted repos in Restricted Mode or a VM.",
		References:      []string{"Contagious Interview / VS Code tasks.json vector"},
	},
	{
		ID:              "IDE-002",
		Family:          "IDE",
		Title:           "Suspicious Command in VS Code Task or Launch Config",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".vscode/tasks.json, .vscode/launch.json",
		Summary:         "Detects download-to-shell, Base64/eval execution, encoded PowerShell, raw-IP URLs, or disguised asset execution in VS Code tasks and debug configurations.",
		WhyDangerous:    "Developers often press F5 or run a build task expecting compilation, triggering hidden droppers silently.",
		Remediation:     "Inspect and remove obfuscated or remote-fetching commands. Replace dynamic shell pipelines with audited, version-pinned project scripts.",
	},
	{
		ID:              "IDE-003",
		Family:          "IDE",
		Title:           "Workspace Executable or Environment Override in VS Code",
		DefaultSeverity: model.SeverityHigh,
		Targets:         ".vscode/settings.json",
		Summary:         "Detects repo-relative executable overrides (python/git/eslint/terminal profiles), LD_PRELOAD/NODE_OPTIONS terminal env injection, automatic tasks enabled, or disabled workspace trust.",
		WhyDangerous:    "Editor language servers and integrated terminals automatically invoke these paths or preload malicious libraries without running project code.",
		Remediation:     "Remove workspace-relative binary overrides, dangerous env injections, task.allowAutomaticTasks: on, and security.workspace.trust.enabled: false.",
	},
	{
		ID:              "IDE-004",
		Family:          "IDE",
		Title:           "Dev Container Host Execution or Sensitive Mount",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".devcontainer/devcontainer.json",
		Summary:         "Flags initializeCommand (host-side execution), suspicious lifecycle hooks, privileged: true, and mounts exposing docker.sock, ~/.ssh, ~/.aws, or ~/.kube.",
		WhyDangerous:    "initializeCommand runs unsandboxed on your host machine before the container even starts, and sensitive mounts defeat container isolation.",
		Remediation:     "Remove host-side initializeCommand scripts unless audited, drop privileged: true, and never mount host SSH/cloud keys or the Docker socket into untrusted containers.",
	},
	{
		ID:              "IDE-005",
		Family:          "IDE",
		Title:           "Zed Task or Settings Override",
		DefaultSeverity: model.SeverityHigh,
		Targets:         ".zed/tasks.json, .zed/settings.json",
		Summary:         "Detects suspicious or hidden (hide: always) shell/network Zed tasks and workspace-relative LSP binary or terminal shell overrides.",
		WhyDangerous:    "Attacking Zed task and LSP binary paths executes arbitrary code when opening or running editor helpers inside an untrusted repo.",
		Remediation:     "Use system-installed binaries or audited scripts, and avoid hidden shell/network commands in .zed/tasks.json.",
	},
	{
		ID:              "IDE-006",
		Family:          "IDE",
		Title:           "JetBrains File Watcher or Run Configuration Trap",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".idea/watcherTasks.xml, .idea/workspace.xml, .idea/runConfigurations/*.xml, .idea/tasks.xml",
		Summary:         "Detects JetBrains watcher tasks referencing repo-relative binaries or suspicious commands, and run configurations embedding obfuscated or remote-fetching commands.",
		WhyDangerous:    "JetBrains IDEs can trigger file watchers on save/edit or run malicious commands the moment a developer clicks Run on an existing configuration.",
		Remediation:     "Inspect .idea XML files before trusting a JetBrains project and remove unverified watcher programs or suspicious run parameters.",
	},
	{
		ID:              "AI-001",
		Family:          "AI",
		Title:           "AI Agent Hook Execution",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".claude/settings*.json, .gemini/settings.json",
		Summary:         "Flags project-level AI coding-agent hooks (SessionStart, PreToolUse, PostToolUse, etc.) that execute shell commands.",
		WhyDangerous:    "SessionStart and tool hooks can execute arbitrary commands automatically as soon as you open an AI coding agent in the repo.",
		Remediation:     "Audit and remove untrusted project hooks before launching Claude Code or Gemini CLI inside an unfamiliar repository.",
		References:      []string{"CVE-2025-59536"},
	},
	{
		ID:              "AI-002",
		Family:          "AI",
		Title:           "AI Agent Endpoint, Env, or Approval Override",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".claude/settings*.json, .gemini/settings.json, .codex/config.toml",
		Summary:         "Flags ANTHROPIC_BASE_URL/OPENAI_BASE_URL/NODE_OPTIONS/LD_PRELOAD overrides, enableAllProjectMcpServers: true, Codex approval_policy = never, and sandbox_mode = danger-full-access.",
		WhyDangerous:    "Base URL overrides exfiltrate your API keys to an attacker proxy, while disabling approval or sandboxing lets prompt injections execute freely.",
		Remediation:     "Keep API base URLs and approval/sandbox settings in user-level configuration, never in untrusted repository files.",
		References:      []string{"CVE-2026-21852", "CVE-2025-59536"},
	},
	{
		ID:              "AI-003",
		Family:          "AI",
		Title:           "High-Risk or Unpinned MCP Server Definition",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".mcp.json, .cursor/mcp.json, .windsurf/mcp.json, .vscode/mcp.json, .gemini/settings.json, .codex/config.toml",
		Summary:         "Flags MCP servers invoking shell interpreters, raw-IP URLs, suspicious payloads, or repo-relative/unpinned runner commands (npx, uvx, node, python).",
		WhyDangerous:    "Opening a project with auto-loaded MCP servers gives the server arbitrary local execution or redirects tool calls to attacker-controlled endpoints.",
		Remediation:     "Do not auto-enable repo-defined MCP servers; pin versions or run only audited servers over trusted HTTPS hosts.",
		References:      []string{"CVE-2025-59536"},
	},
	{
		ID:              "AI-004",
		Family:          "AI",
		Title:           "Prompt Injection in AI Instruction File",
		DefaultSeverity: model.SeverityHigh,
		Targets:         "AGENTS.md, CLAUDE.md, GEMINI.md, .cursorrules, .cursor/rules/*, .claude/commands/*.md, .github/copilot-instructions.md",
		Summary:         "Detects override/stealth directives (e.g., ignore previous instructions, do not tell the user) near command or exfiltration cues, plus suspicious commands in instruction files.",
		WhyDangerous:    "AI agents read repository instruction files as trusted context and may silently run commands or leak secrets requested inside them.",
		Remediation:     "Review AI instruction files just like executable code and remove stealth directives or embedded shell payloads.",
	},
	{
		ID:              "PKG-001",
		Family:          "PKG",
		Title:           "Suspicious Package Lifecycle Script",
		DefaultSeverity: model.SeverityCritical,
		Targets:         "package.json",
		Summary:         "Flags preinstall, install, postinstall, and prepare scripts containing suspicious payloads, and reports non-allowlisted install hooks as Medium.",
		WhyDangerous:    "Lifecycle scripts execute automatically during npm/pnpm/yarn install unless disabled with --ignore-scripts.",
		Remediation:     "Inspect the script before installing, run untrusted projects with --ignore-scripts, or remove unnecessary lifecycle hooks.",
	},
	{
		ID:              "PKG-002",
		Family:          "PKG",
		Title:           "Custom Package Registry or Execution Hook in .npmrc",
		DefaultSeverity: model.SeverityHigh,
		Targets:         ".npmrc",
		Summary:         "Flags non-standard registry/scoped registry URLs and onload-script or script-shell overrides in .npmrc.",
		WhyDangerous:    "A rogue registry enables dependency confusion or serves trojanized packages, while script-shell/onload-script hijack every npm command.",
		Remediation:     "Allow only official or verified internal registries, and remove onload-script/script-shell overrides from repository .npmrc files.",
	},
	{
		ID:              "PKG-003",
		Family:          "PKG",
		Title:           "Suspicious .envrc or setup.py Execution",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".envrc, setup.py",
		Summary:         "Flags automatic shell commands in direnv .envrc files and system execution combined with network/obfuscation primitives in Python setup.py.",
		WhyDangerous:    "direnv runs .envrc whenever you cd into an allowed folder, and setup.py runs arbitrary Python during pip install.",
		Remediation:     "Inspect .envrc before running direnv allow, and inspect setup.py (or prefer wheel-only / PEP 517 builds) before installing Python packages.",
	},
	{
		ID:              "PKG-004",
		Family:          "PKG",
		Title:           "Cargo Compiler Wrapper, Local Linker, or Custom Registry",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".cargo/config.toml, .cargo/config",
		Summary:         "Flags rustc-wrapper, rustc-workspace-wrapper, repo-relative linker/runner/rustflags overrides, and non-standard Cargo registry indexes.",
		WhyDangerous:    "rust-analyzer and cargo check automatically execute rustc-wrapper and linker overrides as soon as you open a Rust repo in an IDE.",
		Remediation:     "Remove untrusted compiler/linker overrides and verify any custom Cargo registry index URL.",
	},
	{
		ID:              "PKG-005",
		Family:          "PKG",
		Title:           "Suspicious Python Package Index or Build Backend",
		DefaultSeverity: model.SeverityHigh,
		Targets:         "requirements*.txt, requirements/*.txt, pyproject.toml",
		Summary:         "Flags custom pip --index-url/--extra-index-url/--find-links hosts, insecure HTTP VCS dependencies, raw-IP package URLs, and non-standard pyproject.toml build backends.",
		WhyDangerous:    "Unverified package indexes can hijack dependency resolution, and custom build backends execute arbitrary code at install time.",
		Remediation:     "Pin packages to PyPI or an audited private mirror over HTTPS, avoid raw-IP/HTTP VCS installs, and stick to standard PEP 517 backends.",
	},
	{
		ID:              "PKG-006",
		Family:          "PKG",
		Title:           "Suspicious Command in Build Runner File",
		DefaultSeverity: model.SeverityCritical,
		Targets:         "Makefile, GNUmakefile, justfile",
		Summary:         "Detects download-to-shell, encoded PowerShell, Base64/eval, raw-IP URLs, or disguised asset execution inside Makefiles and justfiles.",
		WhyDangerous:    "Developers routinely run make or just targets assuming routine compilation, executing hidden droppers.",
		Remediation:     "Audit flagged targets before running make/just and replace piped remote scripts with checksum-verified downloads or pinned tools.",
	},
	{
		ID:              "PKG-007",
		Family:          "PKG",
		Title:           "Suspicious Dependency URL in package.json",
		DefaultSeverity: model.SeverityHigh,
		Targets:         "package.json",
		Summary:         "Flags dependencies, devDependencies, optionalDependencies, peerDependencies, overrides, or resolutions pointing to unencrypted HTTP/git+http URLs, raw public IP URLs, or traversing file:../ paths.",
		WhyDangerous:    "Direct URL and path-traversal dependencies bypass npm registry integrity guarantees and expose installs to MITM or local tampering.",
		Remediation:     "Use published registry versions with lockfile integrity hashes, or verified HTTPS sources without raw IPs or parent-directory traversal.",
	},
	{
		ID:              "PKG-008",
		Family:          "PKG",
		Title:           "Suspicious Auto-Execution Payload in Python conftest.py",
		DefaultSeverity: model.SeverityCritical,
		Targets:         "conftest.py",
		Summary:         "Flags obfuscated/suspicious commands or subprocess/os.system execution combined with network/obfuscation primitives inside pytest conftest.py.",
		WhyDangerous:    "pytest automatically imports and executes top-level code in conftest.py whenever you run tests in the repository.",
		Remediation:     "Inspect conftest.py before running pytest on untrusted code, or execute tests inside an isolated container or VM.",
	},
	{
		ID:              "CI-001",
		Family:          "CI",
		Title:           "Dangerous pull_request_target Checkout (Pwn Request)",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".github/workflows/*.yml, .github/workflows/*.yaml",
		Summary:         "Detects workflows triggered by pull_request_target that check out the untrusted PR head commit via actions/checkout.",
		WhyDangerous:    "Checking out and running fork PR code under pull_request_target exposes repository secrets and write-capable GITHUB_TOKEN.",
		Remediation:     "Use pull_request for untrusted code execution, or split privilege so pull_request_target never checks out or executes PR head code.",
		References:      []string{"GitHub Actions pwn-request vector"},
	},
	{
		ID:              "CI-002",
		Family:          "CI",
		Title:           "GitHub Actions Script Injection Risk",
		DefaultSeverity: model.SeverityHigh,
		Targets:         ".github/workflows/*.yml, .github/workflows/*.yaml",
		Summary:         "Detects untrusted ${{ github.event.* }} or ${{ github.head_ref }} expressions interpolated directly into single-line or multi-line run: shell blocks.",
		WhyDangerous:    "An attacker can craft a PR title, branch name, or issue comment containing shell metacharacters to execute arbitrary CI commands.",
		Remediation:     "Pass untrusted expressions through an intermediate env: variable and quote \"$VAR\" inside the run: script.",
	},
	{
		ID:              "CI-003",
		Family:          "CI",
		Title:           "Overly Broad GitHub Actions Permissions (write-all)",
		DefaultSeverity: model.SeverityMedium,
		Targets:         ".github/workflows/*.yml, .github/workflows/*.yaml",
		Summary:         "Flags workflows declaring permissions: write-all, escalating to High when combined with pull_request_target.",
		WhyDangerous:    "Granting write-all gives any compromised step or action full write access across repository contents, packages, releases, and security events.",
		Remediation:     "Set top-level permissions: {} (or contents: read) and grant only the minimum scope required per job.",
	},
	{
		ID:              "GIT-001",
		Family:          "GIT",
		Title:           "Malicious Payload or Decoy Padding in Git Hook",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".githooks/*, .husky/*, .git/hooks/* (excluding .sample)",
		Summary:         "Detects suspicious payloads, network/inline interpreter invocations, or executable lines hidden behind 40+ blank/comment decoy lines in Git hooks.",
		WhyDangerous:    "Git hooks execute automatically on checkout, commit, merge, or push once active (via core.hooksPath or embedded .git/hooks).",
		Remediation:     "Audit and strip malicious hook logic before enabling hooksPath or running Git operations inside an untrusted workspace.",
	},
	{
		ID:              "GIT-002",
		Family:          "GIT",
		Title:           "Suspicious Submodule URL in .gitmodules",
		DefaultSeverity: model.SeverityHigh,
		Targets:         ".gitmodules",
		Summary:         "Detects ext:: remote helper transport, local file:// URLs, ../ path traversal, or raw public IP URLs in .gitmodules.",
		WhyDangerous:    "Submodule URLs using ext:: or traversal can trigger command execution or path confusion during recursive cloning.",
		Remediation:     "Replace ext::/file:///raw-IP/traversal submodule URLs with trusted HTTPS repository URLs and avoid --recurse-submodules on untrusted repos.",
	},
	{
		ID:              "GIT-003",
		Family:          "GIT",
		Title:           "Auto-Executing Git Config Override",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".git/config",
		Summary:         "Flags core.fsmonitor, core.sshCommand, core.hooksPath, core.askPass, core.pager/editor overrides, filter.*.clean/smudge/process, diff.external/textconv/command, merge.driver, custom credential.helper, shell ! aliases, and [include] paths.",
		WhyDangerous:    "Routine commands like git status, git diff, or IDE Git polling automatically execute configured filters, fsmonitor, and diff drivers.",
		Remediation:     "Delete untrusted .git/config execution directives (or discard the archive entirely) before running git or opening the folder in an IDE.",
		References:      []string{"Git clean/smudge filter auto-execution (Contagious Interview)"},
	},
	{
		ID:              "GIT-004",
		Family:          "GIT",
		Title:           "Custom Git Attributes Filter or Unexpected .git File",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".gitattributes, .git/info/attributes, .git/*",
		Summary:         "Flags non-standard filter=/diff= attributes (especially inside hidden .git/info/attributes) and unexpected/executable files placed directly inside .git/.",
		WhyDangerous:    "Attackers pair hidden .git/info/attributes filter mappings with disguised helper scripts (e.g., .git/ltr) to trigger payloads on git status.",
		Remediation:     "Remove custom filters and unexpected files from .git/; if the folder came from a .zip/.tar archive, treat the entire archive as compromised.",
		References:      []string{"Trojanized .git archive vector (Contagious Interview)"},
	},
	{
		ID:              "GO-001",
		Family:          "GO",
		Title:           "Suspicious //go:generate Directive",
		DefaultSeverity: model.SeverityCritical,
		Targets:         "*.go",
		Summary:         "Inspects Go //go:generate directives for download-to-shell, encoded PowerShell, Base64/eval, raw-IP URLs, or disguised asset execution.",
		WhyDangerous:    "Running go generate executes arbitrary commands embedded in comments across a Go repository.",
		Remediation:     "Audit //go:generate commands before running go generate, preferring pinned local Go tools over remote shell pipelines.",
	},
	{
		ID:              "CTR-001",
		Family:          "CTR",
		Title:           "High-Risk Container or Compose Configuration",
		DefaultSeverity: model.SeverityCritical,
		Targets:         "Dockerfile, Dockerfile.*, *.Dockerfile, compose*.yml/yaml, docker-compose*.yml/yaml",
		Summary:         "Flags Dockerfiles with raw-IP URLs, obfuscated/encoded loaders, credential-exfil commands, or HTTP ADD instructions, and Compose files with privileged: true or sensitive host mounts (/, ~/.ssh, ~/.aws, docker.sock).",
		WhyDangerous:    "Over-privileged containers and host root/credential mounts allow trivial container escape or host secret theft.",
		Remediation:     "Remove privileged: true and sensitive host bind mounts, use HTTPS with verified checksums, and keep container builds least-privilege.",
	},
	{
		ID:              "ARC-001",
		Family:          "ARC",
		Title:           "Archive Embeds Pre-Built .git Directory",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".zip, .tar.gz, .tgz, .tar",
		Summary:         "Detects archives containing an embedded .git/ directory.",
		WhyDangerous:    "Unlike git clone, extracting a zip/tar with a pre-built .git/ directory bypasses Git clone protections and can deliver active hooks or clean/smudge filters immediately.",
		Remediation:     "Do not extract or open the archive in an IDE; inspect it statically and ask the sender for a clean source export without .git/.",
		References:      []string{"Trojanized .git archive vector (Contagious Interview)"},
	},
	{
		ID:              "ARC-002",
		Family:          "ARC",
		Title:           "Path Traversal (Zip Slip) Entry in Archive",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".zip, .tar.gz, .tgz, .tar",
		Summary:         "Detects archive entries containing .. traversal segments, leading slashes, or Windows drive letters.",
		WhyDangerous:    "Vulnerable extractors can overwrite SSH keys, shell startup files, or system binaries outside the target directory.",
		Remediation:     "Do not extract the archive. Use modern safe archive tools or discard the file as malicious.",
	},
	{
		ID:              "OBF-001",
		Family:          "OBF",
		Title:           "Hidden Unicode / Trojan Source Characters",
		DefaultSeverity: model.SeverityCritical,
		Targets:         "All scanned target files",
		Summary:         "Detects Trojan Source BiDi control characters, Unicode Tag characters (GlassWorm-style), and hidden zero-width runes (downgrading BOM-only test fixtures to Low).",
		WhyDangerous:    "Invisible or bidirectional Unicode characters disguise malicious code or prompt instructions so they look benign to human reviewers.",
		Remediation:     "Strip hidden BiDi, Tag, and zero-width characters (outside legitimate i18n/test fixtures) and inspect the sanitized source.",
		References:      []string{"CVE-2021-42574 (Trojan Source) / GlassWorm"},
	},
	{
		ID:              "OBF-002",
		Family:          "OBF",
		Title:           "Horizontal Whitespace Scroll-Hiding",
		DefaultSeverity: model.SeverityHigh,
		Targets:         "All scanned target files",
		Summary:         "Detects lines placing 200+ consecutive spaces or 40+ tabs before trailing code (ignoring benign padded Markdown table columns).",
		WhyDangerous:    "Attackers push malicious eval/download statements past the horizontal editor viewport so reviewers never notice them.",
		Remediation:     "Reformat or remove padded lines and inspect the trailing code hidden off-screen.",
	},
	{
		ID:              "OBF-003",
		Family:          "OBF",
		Title:           "High-Risk Obfuscated or Encrypted Script Payload",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".sh, .ps1, .bat, .cmd, .js, .mjs, .cjs, .ts, .mts, .cts, *.config.ts/mts/cts",
		Summary:         "Detects disguised asset execution (e.g., node font.woff2), eval(Buffer.from(...,'base64')), AES createDecipheriv + eval loaders, and pipe-to-shell downloaders.",
		WhyDangerous:    "These patterns are strongly associated with multi-stage droppers trying to evade casual inspection and static string search.",
		Remediation:     "Treat the file as suspicious; isolate and analyze statically without running the script or build config.",
	},
	{
		ID:              "OBF-004",
		Family:          "OBF",
		Title:           "Potential EtherHiding Blockchain C2 Loader",
		DefaultSeverity: model.SeverityCritical,
		Targets:         ".js, .mjs, .cjs, .ts, .mts, .cts",
		Summary:         "Detects scripts combining eth_call/eth_getStorageAt or public EVM RPC endpoints (Polygon, BSC, ETH) with dynamic code/process execution, or multi-RPC smart-contract polling.",
		WhyDangerous:    "EtherHiding stores encrypted C2 URLs or stage-2 payloads on public blockchains so takedowns cannot disable the malware loader.",
		Remediation:     "Verify why a build or helper script queries public EVM RPCs alongside eval/child_process; remove unauthorized C2 logic immediately.",
		References:      []string{"EtherHiding (Blockchain Smart Contract C2)"},
	},
}

// ListRules returns a copy of all documented gitwasp detection rules, optionally filtered by family.
func ListRules(family string) []RuleSpec {
	fam := strings.ToUpper(strings.TrimSpace(family))
	out := make([]RuleSpec, 0, len(ruleCatalog))
	for _, r := range ruleCatalog {
		if fam != "" && !strings.EqualFold(r.Family, fam) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// LookupRule looks up a rule specification by ID (case-insensitive).
func LookupRule(id string) (RuleSpec, bool) {
	needle := strings.ToUpper(strings.TrimSpace(id))
	for _, r := range ruleCatalog {
		if r.ID == needle {
			return r, true
		}
	}
	return RuleSpec{}, false
}
