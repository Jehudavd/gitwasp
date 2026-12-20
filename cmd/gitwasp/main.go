package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime/debug"
	"strings"

	"github.com/Jehudavd/gitwasp/internal/config"
	"github.com/Jehudavd/gitwasp/internal/gitclone"
	"github.com/Jehudavd/gitwasp/internal/model"
	"github.com/Jehudavd/gitwasp/internal/report"
	"github.com/Jehudavd/gitwasp/internal/scanner"
	"github.com/Jehudavd/gitwasp/internal/source"
)

const defaultDevVersion = "v0.6.0-dev"

var (
	version = defaultDevVersion
	commit  = "none"
	date    = "unknown"
)

func normalizeVersionPrefix(ver string) string {
	ver = strings.TrimSpace(ver)
	if ver == "" {
		return ver
	}
	if ver[0] >= '0' && ver[0] <= '9' {
		return "v" + ver
	}
	return ver
}

func resolveVersionValue(ver string, bi *debug.BuildInfo) string {
	if ver == defaultDevVersion && bi != nil && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return normalizeVersionPrefix(bi.Main.Version)
	}
	return normalizeVersionPrefix(ver)
}

func resolvedVersion() string {
	bi, _ := debug.ReadBuildInfo()
	return resolveVersionValue(version, bi)
}

func formatVersion() string {
	bi, _ := debug.ReadBuildInfo()
	return formatVersionFrom(version, commit, date, bi)
}

func formatVersionFrom(ver, rev, built string, bi *debug.BuildInfo) string {
	ver = resolveVersionValue(ver, bi)
	if rev == "none" && built == "unknown" {
		return fmt.Sprintf("gitwasp %s", ver)
	}
	return fmt.Sprintf("gitwasp %s (commit: %s, built: %s)", ver, rev, built)
}

type stringListFlag []string

func (s *stringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			*s = append(*s, trimmed)
		}
	}
	return nil
}

type cliDeps struct {
	apiBaseURL  string
	httpClient  *http.Client
	stdin       io.Reader
	runClone    func(ctx context.Context, cloneURL, destDir string, stdout, stderr io.Writer) error
	checkGitVer func(ctx context.Context) (string, string)
}

func defaultDeps() cliDeps {
	return cliDeps{
		stdin:       os.Stdin,
		runClone:    gitclone.RunSafeClone,
		checkGitVer: gitclone.CheckLocalGitVersion,
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithDeps(args, stdout, stderr, defaultDeps())
}

func runWithDeps(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	switch args[0] {
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, formatVersion())
		return 0
	case "scan":
		return runScan(args[1:], stdout, stderr, deps)
	case "clone":
		return runCloneCmd(args[1:], stdout, stderr, deps)
	case "rules":
		return runRulesCmd(args[1:], stdout, stderr)
	case "explain":
		return runExplainCmd(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "gitwasp: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 1
	}
}

var commonPolicyValueFlags = map[string]bool{
	"ref":         true,
	"token":       true,
	"config":      true,
	"ignore-rule": true,
	"ignore-path": true,
	"fail-on":     true,
	"remote-mode": true,
	"html":        true,
	"family":      true,
}

func resolvePolicy(configPath string, ignoreRules, ignorePaths []string, failOn, remoteMode string) (config.Config, error) {
	var base config.Config
	if strings.TrimSpace(configPath) != "" {
		loaded, err := config.Load(configPath)
		if err != nil {
			return config.Config{}, err
		}
		base = loaded
	}
	return config.Merge(base, ignoreRules, ignorePaths, failOn, remoteMode)
}

func runScan(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var ignoreRules stringListFlag
	var ignorePaths stringListFlag

	jsonOut := fs.Bool("json", false, "output scan result as JSON")
	sarifOut := fs.Bool("sarif", false, "output scan result as SARIF 2.1.0 JSON")
	summaryOut := fs.Bool("summary", false, "output compact one-line-per-finding summary")
	noColor := fs.Bool("no-color", false, "disable ANSI terminal colors")
	refFlag := fs.String("ref", "", "branch, tag, or commit SHA for remote scans")
	tokenFlag := fs.String("token", "", "forge API token (defaults to GITHUB_TOKEN / GITLAB_TOKEN / CODEBERG_TOKEN)")
	configFlag := fs.String("config", "", "explicit path to .gitwasp.json policy file (never auto-loaded from target)")
	fs.Var(&ignoreRules, "ignore-rule", "rule ID to suppress (repeatable or comma-separated)")
	fs.Var(&ignorePaths, "ignore-path", "glob path pattern to suppress (repeatable or comma-separated)")
	failOnFlag := fs.String("fail-on", "", "minimum severity to exit non-zero (critical, high, medium, low, none)")
	remoteModeFlag := fs.String("remote-mode", "", "remote scan mode: tarball (default) or api (GitHub only)")
	htmlFlag := fs.String("html", "", "write a self-contained editorial HTML report to path")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: gitwasp scan [flags] <local-path | archive.zip/.tar.gz | repo-url | owner/repo>")
		fmt.Fprintln(stderr, "Supported remotes: github.com, gitlab.com, codeberg.org")
		fmt.Fprintln(stderr, "Examples:")
		fmt.Fprintln(stderr, "  gitwasp scan cli/cli")
		fmt.Fprintln(stderr, "  gitwasp scan https://gitlab.com/group/repo")
		fmt.Fprintln(stderr, "  gitwasp scan ./coding-test.zip")
		fmt.Fprintln(stderr, "  gitwasp scan --summary --fail-on high .")
	}

	if err := fs.Parse(reorderFlags(args, commonPolicyValueFlags)); err != nil {
		return 1
	}

	if *jsonOut && *sarifOut {
		fmt.Fprintln(stderr, "gitwasp: --json and --sarif cannot be used together")
		return 1
	}
	if *summaryOut && (*jsonOut || *sarifOut) {
		fmt.Fprintln(stderr, "gitwasp: --summary cannot be used with --json or --sarif")
		return 1
	}

	if fs.NArg() != 1 {
		fs.Usage()
		return 1
	}

	cfg, err := resolvePolicy(*configFlag, ignoreRules, ignorePaths, *failOnFlag, *remoteModeFlag)
	if err != nil {
		fmt.Fprintf(stderr, "gitwasp: %v\n", err)
		return 1
	}

	target := fs.Arg(0)

	var res model.ScanResult

	if info, statErr := os.Stat(target); statErr == nil {
		if !info.IsDir() && source.IsZipFile(target) {
			files, skipped, meta, err := source.CollectZip(target)
			if err != nil {
				fmt.Fprintf(stderr, "gitwasp: %v\n", err)
				return 1
			}
			extra := buildArchiveFindings(meta)
			res = scanner.ScanWithExtraFindings(target, "zip archive (zero-extraction)", files, skipped, extra)
			if meta.Truncated && meta.TruncateReason != "" {
				res.Notices = append(res.Notices, "Archive scan truncated: "+meta.TruncateReason)
			}
		} else if !info.IsDir() && source.IsTarArchive(target) {
			files, skipped, meta, err := source.CollectTar(target)
			if err != nil {
				fmt.Fprintf(stderr, "gitwasp: %v\n", err)
				return 1
			}
			extra := buildArchiveFindings(meta)
			res = scanner.ScanWithExtraFindings(target, "tar archive (zero-extraction)", files, skipped, extra)
			if meta.Truncated && meta.TruncateReason != "" {
				res.Notices = append(res.Notices, "Archive scan truncated: "+meta.TruncateReason)
			}
		} else {
			files, skipped, err := source.CollectLocal(target)
			if err != nil {
				fmt.Fprintf(stderr, "gitwasp: %v\n", err)
				return 1
			}
			res = scanner.Scan(target, "local (zero-execution)", files, skipped)
		}
	} else if source.LooksLikeRemoteTarget(target) {
		repo, err := source.ParseRemoteTarget(target)
		if err != nil {
			fmt.Fprintf(stderr, "gitwasp: %v\n", err)
			return 1
		}
		remoteRes, err := source.CollectRemote(context.Background(), repo, source.RemoteOptions{
			APIBaseURL: deps.apiBaseURL,
			Token:      *tokenFlag,
			Ref:        *refFlag,
			HTTPClient: deps.httpClient,
			Mode:       cfg.RemoteMode,
		})
		if err != nil {
			fmt.Fprintf(stderr, "gitwasp: %v\n", err)
			return 1
		}
		extra := buildArchiveFindings(remoteRes.Archive)
		res = scanner.ScanWithExtraFindings(repo.CloneURL, remoteRes.Mode, remoteRes.Files, remoteRes.Skipped, extra)
		res.Notices = append(res.Notices, remoteRes.Notices...)
	} else {
		files, skipped, err := source.CollectLocal(target)
		if err != nil {
			fmt.Fprintf(stderr, "gitwasp: %v\n", err)
			return 1
		}
		res = scanner.Scan(target, "local (zero-execution)", files, skipped)
	}

	res = config.Apply(res, cfg)
	exitCode := config.ExitCodeForPolicy(res, cfg.FailOn)

	if strings.TrimSpace(*htmlFlag) != "" {
		if err := writeHTMLReportFile(*htmlFlag, res, resolvedVersion()); err != nil {
			fmt.Fprintf(stderr, "gitwasp: writing HTML report: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "gitwasp: HTML report written to %s\n", *htmlFlag)
	}

	if *jsonOut {
		if err := report.WriteJSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "gitwasp: writing JSON report: %v\n", err)
			return 1
		}
		return exitCode
	}

	if *sarifOut {
		if err := report.WriteSARIF(stdout, res, resolvedVersion()); err != nil {
			fmt.Fprintf(stderr, "gitwasp: writing SARIF report: %v\n", err)
			return 1
		}
		return exitCode
	}

	useColor := !*noColor && os.Getenv("NO_COLOR") == "" && isInteractiveWriter(stdout)
	if *summaryOut {
		if err := report.WriteTerminalSummary(stdout, res, useColor); err != nil {
			fmt.Fprintf(stderr, "gitwasp: writing summary: %v\n", err)
			return 1
		}
		return exitCode
	}
	if err := report.WriteTerminal(stdout, res, useColor); err != nil {
		fmt.Fprintf(stderr, "gitwasp: writing report: %v\n", err)
		return 1
	}

	return exitCode
}

func runCloneCmd(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("clone", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var ignoreRules stringListFlag
	var ignorePaths stringListFlag

	refFlag := fs.String("ref", "", "branch, tag, or commit SHA to scan before cloning")
	yesFlag := fs.Bool("yes", false, "proceed automatically on WARN verdict without prompting")
	forceFlag := fs.Bool("force", false, "proceed even on DANGER verdict (unsafe)")
	noColor := fs.Bool("no-color", false, "disable ANSI terminal colors")
	tokenFlag := fs.String("token", "", "forge API token (defaults to GITHUB_TOKEN / GITLAB_TOKEN / CODEBERG_TOKEN)")
	configFlag := fs.String("config", "", "explicit path to .gitwasp.json policy file (never auto-loaded from target)")
	fs.Var(&ignoreRules, "ignore-rule", "rule ID to suppress (repeatable or comma-separated)")
	fs.Var(&ignorePaths, "ignore-path", "glob path pattern to suppress (repeatable or comma-separated)")
	failOnFlag := fs.String("fail-on", "", "minimum severity to block/prompt (critical, high, medium, low, none)")
	remoteModeFlag := fs.String("remote-mode", "", "remote scan mode: tarball (default) or api (GitHub only)")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: gitwasp clone [flags] <repo-url | owner/repo> [dest-dir]")
	}

	if err := fs.Parse(reorderFlags(args, commonPolicyValueFlags)); err != nil {
		return 1
	}

	if fs.NArg() < 1 || fs.NArg() > 2 {
		fs.Usage()
		return 1
	}

	cfg, err := resolvePolicy(*configFlag, ignoreRules, ignorePaths, *failOnFlag, *remoteModeFlag)
	if err != nil {
		fmt.Fprintf(stderr, "gitwasp: %v\n", err)
		return 1
	}

	target := fs.Arg(0)
	destDir := ""
	if fs.NArg() == 2 {
		destDir = fs.Arg(1)
	}

	repo, err := source.ParseRemoteTarget(target)
	if err != nil {
		fmt.Fprintf(stderr, "gitwasp: %v\n", err)
		return 1
	}
	if err := gitclone.ValidateCloneArgs(repo.CloneURL, destDir); err != nil {
		fmt.Fprintf(stderr, "gitwasp: %v\n", err)
		return 1
	}

	ctx := context.Background()
	if deps.checkGitVer != nil {
		if _, warn := deps.checkGitVer(ctx); warn != "" {
			fmt.Fprintln(stderr, warn)
		}
	}

	remoteRes, err := source.CollectRemote(ctx, repo, source.RemoteOptions{
		APIBaseURL: deps.apiBaseURL,
		Token:      *tokenFlag,
		Ref:        *refFlag,
		HTTPClient: deps.httpClient,
		Mode:       cfg.RemoteMode,
	})
	if err != nil {
		fmt.Fprintf(stderr, "gitwasp: %v\n", err)
		return 1
	}

	extra := buildArchiveFindings(remoteRes.Archive)
	res := scanner.ScanWithExtraFindings(repo.CloneURL, remoteRes.Mode, remoteRes.Files, remoteRes.Skipped, extra)
	res.Notices = append(res.Notices, remoteRes.Notices...)
	res = config.Apply(res, cfg)

	useColor := !*noColor && os.Getenv("NO_COLOR") == "" && isInteractiveWriter(stdout)
	if err := report.WriteTerminal(stdout, res, useColor); err != nil {
		fmt.Fprintf(stderr, "gitwasp: writing report: %v\n", err)
		return 1
	}

	policyCode := config.ExitCodeForPolicy(res, cfg.FailOn)
	switch policyCode {
	case 2:
		if !*forceFlag {
			fmt.Fprintln(stderr, "gitwasp: clone blocked due to DANGER verdict (re-run with --force to override)")
			return 2
		}
		fmt.Fprintln(stderr, "gitwasp: warning: proceeding with clone due to --force despite DANGER findings")
	case 1:
		if !*yesFlag && !*forceFlag {
			fmt.Fprint(stderr, "Proceed with git clone despite warnings? [y/N]: ")
			if !readConfirmation(deps.stdin) {
				fmt.Fprintln(stderr, "gitwasp: clone aborted by user")
				return 1
			}
		}
	}

	if err := deps.runClone(ctx, repo.CloneURL, destDir, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "gitwasp: git clone failed: %v\n", err)
		return 1
	}
	return 0
}

func readConfirmation(r io.Reader) bool {
	if r == nil {
		return false
	}
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}

func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flags []string
	var positional []string
	stop := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		if stop {
			positional = append(positional, a)
			continue
		}
		if a == "--" {
			stop = true
			positional = append(positional, a)
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			if !strings.Contains(a, "=") {
				name := strings.TrimLeft(a, "-")
				if valueFlags[name] && i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}
			continue
		}
		positional = append(positional, a)
	}
	return append(flags, positional...)
}

func isInteractiveWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func buildArchiveFindings(meta source.ArchiveMeta) []model.Finding {
	var extra []model.Finding
	if meta.HasEmbeddedGit {
		sample := ".git/"
		if len(meta.EmbeddedGitPaths) > 0 {
			sample = meta.EmbeddedGitPaths[0]
		}
		extra = append(extra, model.Finding{
			RuleID:    "ARC-001",
			Title:     "Archive Embeds Pre-Built .git Directory",
			Severity:  model.SeverityCritical,
			File:      sample,
			Line:      0,
			Detail:    "Archive contains an embedded .git/ directory (bypasses git clone safety protections and can auto-execute .git/config filters or hooks when opened in an IDE)",
			Snippet:   strings.Join(meta.EmbeddedGitPaths, ", "),
			Reference: "Trojanized .git archive vector (Contagious Interview)",
		})
	}
	if meta.HasZipSlip {
		sample := meta.ZipSlipPaths[0]
		extra = append(extra, model.Finding{
			RuleID:   "ARC-002",
			Title:    "Path Traversal (Zip Slip) Entry in Archive",
			Severity: model.SeverityCritical,
			File:     sample,
			Line:     0,
			Detail:   "Archive entry path escapes extraction directory via traversal or absolute path",
			Snippet:  strings.Join(meta.ZipSlipPaths, ", "),
		})
	}
	return extra
}

func writeHTMLReportFile(outPath string, res model.ScanResult, toolVersion string) error {
	var buf bytes.Buffer
	adviceFn := func(ruleID string) (report.RuleAdvice, bool) {
		spec, ok := scanner.LookupRule(ruleID)
		if !ok {
			return report.RuleAdvice{}, false
		}
		return report.RuleAdvice{
			WhyDangerous: spec.WhyDangerous,
			Remediation:  spec.Remediation,
			Targets:      spec.Targets,
		}, true
	}
	if err := report.WriteHTML(&buf, res, toolVersion, adviceFn); err != nil {
		return err
	}
	return os.WriteFile(outPath, buf.Bytes(), 0o644)
}

func runRulesCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output rule catalog as JSON")
	familyFlag := fs.String("family", "", "filter by rule family (IDE, AI, PKG, CI, GIT, GO, CTR, ARC, OBF)")
	if err := fs.Parse(reorderFlags(args, commonPolicyValueFlags)); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "Usage: gitwasp rules [--family <family>] [--json]")
		return 1
	}

	rules := scanner.ListRules(*familyFlag)
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rules); err != nil {
			fmt.Fprintf(stderr, "gitwasp: encoding rules JSON: %v\n", err)
			return 1
		}
		return 0
	}

	if len(rules) == 0 {
		fmt.Fprintf(stdout, "No rules found for family %q.\n", *familyFlag)
		return 0
	}
	fmt.Fprintf(stdout, "%-8s  %-8s  %-4s  %s\n", "ID", "SEVERITY", "FAM", "TITLE")
	fmt.Fprintln(stdout, strings.Repeat("-", 72))
	for _, r := range rules {
		fmt.Fprintf(stdout, "%-8s  %-8s  %-4s  %s\n", r.ID, r.DefaultSeverity, r.Family, r.Title)
	}
	fmt.Fprintf(stdout, "\nTotal: %d rules (run 'gitwasp explain <RULE-ID>' for details)\n", len(rules))
	return 0
}

func runExplainCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output rule explanation as JSON")
	if err := fs.Parse(reorderFlags(args, commonPolicyValueFlags)); err != nil {
		return 1
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "Usage: gitwasp explain [--json] <RULE-ID>")
		return 1
	}

	spec, ok := scanner.LookupRule(fs.Arg(0))
	if !ok {
		fmt.Fprintf(stderr, "gitwasp: unknown rule ID %q (run 'gitwasp rules' to list all rules)\n", fs.Arg(0))
		return 1
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(spec); err != nil {
			fmt.Fprintf(stderr, "gitwasp: encoding rule JSON: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "\n%s · %s\n", spec.ID, spec.Title)
	fmt.Fprintf(stdout, "Family     : %s\n", spec.Family)
	fmt.Fprintf(stdout, "Severity   : %s\n", spec.DefaultSeverity)
	fmt.Fprintf(stdout, "Targets    : %s\n", spec.Targets)
	fmt.Fprintf(stdout, "\nSummary\n  %s\n", spec.Summary)
	fmt.Fprintf(stdout, "\nWhy it matters\n  %s\n", spec.WhyDangerous)
	fmt.Fprintf(stdout, "\nRemediation\n  %s\n", spec.Remediation)
	if len(spec.References) > 0 {
		fmt.Fprintf(stdout, "\nReferences\n")
		for _, ref := range spec.References {
			fmt.Fprintf(stdout, "  - %s\n", ref)
		}
	}
	fmt.Fprintln(stdout)
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "gitwasp - Pre-clone, pre-extract, and pre-open security inspector for untrusted Git repos and archives")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  gitwasp scan [flags] <local-path | archive.zip/.tar.gz | repo-url | owner/repo>")
	fmt.Fprintln(w, "  gitwasp clone [flags] <repo-url | owner/repo> [dest-dir]")
	fmt.Fprintln(w, "  gitwasp rules [--family <family>] [--json]")
	fmt.Fprintln(w, "  gitwasp explain [--json] <RULE-ID>")
	fmt.Fprintln(w, "  gitwasp version")
	fmt.Fprintln(w, "  gitwasp help")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Key Flags:")
	fmt.Fprintln(w, "  --summary | --json | --sarif  Output format")
	fmt.Fprintln(w, "  --html <path>                 Write self-contained editorial HTML report")
	fmt.Fprintln(w, "  --config <path>               Explicit .gitwasp.json policy (never auto-loaded from target)")
	fmt.Fprintln(w, "  --ignore-rule <ID>            Suppress rule ID (repeatable or comma-separated)")
	fmt.Fprintln(w, "  --ignore-path <glob>          Suppress matching file path glob (repeatable or comma-separated)")
	fmt.Fprintln(w, "  --fail-on <level>             Exit non-zero threshold: critical, high, medium, low, none")
	fmt.Fprintln(w, "  --remote-mode <mode>          Remote scan mode: tarball (default) or api (GitHub only)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Supported Remotes:")
	fmt.Fprintln(w, "  github.com (owner/repo or URL), gitlab.com, codeberg.org")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Examples:")
	fmt.Fprintln(w, "  gitwasp scan cli/cli")
	fmt.Fprintln(w, "  gitwasp scan https://gitlab.com/group/repo")
	fmt.Fprintln(w, "  gitwasp scan --html report.html ./coding-test.zip")
	fmt.Fprintln(w, "  gitwasp scan --summary --fail-on high ./untrusted-repo")
	fmt.Fprintln(w, "  gitwasp explain AI-003")
	fmt.Fprintln(w, "  gitwasp clone owner/repo")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Exit Codes:")
	fmt.Fprintln(w, "  0  SAFE   - No findings (or below --fail-on threshold)")
	fmt.Fprintln(w, "  1  WARN   - Medium/Low findings, aborted clone, or CLI error")
	fmt.Fprintln(w, "  2  DANGER - Critical/High findings detected")
}
