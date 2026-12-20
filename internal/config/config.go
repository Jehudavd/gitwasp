package config

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Jehudavd/gitwasp/internal/model"
	"github.com/Jehudavd/gitwasp/internal/source"
)

const maxConfigBytes = 256 * 1024

// Config holds explicit policy settings loaded from --config and/or CLI flags.
// It is never auto-discovered from inside an untrusted scanned target directory.
type Config struct {
	IgnoreRules []string `json:"ignore_rules,omitempty"`
	IgnorePaths []string `json:"ignore_paths,omitempty"`
	FailOn      string   `json:"fail_on,omitempty"`
	RemoteMode  string   `json:"remote_mode,omitempty"`
}

// Load reads and strictly validates a gitwasp JSON configuration file.
func Load(cfgPath string) (Config, error) {
	info, err := os.Lstat(cfgPath)
	if err != nil {
		return Config{}, fmt.Errorf("reading config %q: %w", cfgPath, err)
	}
	if !info.Mode().IsRegular() {
		return Config{}, fmt.Errorf("config %q must be a regular file", cfgPath)
	}
	if info.Size() > maxConfigBytes {
		return Config{}, fmt.Errorf("config %q exceeds maximum size (%d bytes)", cfgPath, maxConfigBytes)
	}

	f, err := os.Open(cfgPath)
	if err != nil {
		return Config{}, fmt.Errorf("opening config %q: %w", cfgPath, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("reading config %q: %w", cfgPath, err)
	}
	if len(data) > maxConfigBytes {
		return Config{}, fmt.Errorf("config %q exceeds maximum size (%d bytes)", cfgPath, maxConfigBytes)
	}

	var cfg Config
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parsing config %q: %w", cfgPath, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Config{}, fmt.Errorf("parsing config %q: unexpected trailing content", cfgPath)
	}

	if err := cfg.NormalizeAndValidate(); err != nil {
		return Config{}, fmt.Errorf("invalid config %q: %w", cfgPath, err)
	}
	return cfg, nil
}

// Merge combines a base config with explicit CLI flag overrides and validates the result.
func Merge(base Config, ignoreRules, ignorePaths []string, failOn, remoteMode string) (Config, error) {
	merged := Config{
		IgnoreRules: append(append([]string{}, base.IgnoreRules...), ignoreRules...),
		IgnorePaths: append(append([]string{}, base.IgnorePaths...), ignorePaths...),
		FailOn:      base.FailOn,
		RemoteMode:  base.RemoteMode,
	}
	if strings.TrimSpace(failOn) != "" {
		merged.FailOn = failOn
	}
	if strings.TrimSpace(remoteMode) != "" {
		merged.RemoteMode = remoteMode
	}
	if err := merged.NormalizeAndValidate(); err != nil {
		return Config{}, err
	}
	return merged, nil
}

// NormalizeAndValidate cleans and validates all fields of cfg.
func (c *Config) NormalizeAndValidate() error {
	normRules := make([]string, 0, len(c.IgnoreRules))
	seenRules := make(map[string]bool, len(c.IgnoreRules))
	for _, r := range c.IgnoreRules {
		up := strings.ToUpper(strings.TrimSpace(r))
		if up == "" {
			return fmt.Errorf("ignore_rules cannot contain an empty rule ID")
		}
		if !seenRules[up] {
			seenRules[up] = true
			normRules = append(normRules, up)
		}
	}
	c.IgnoreRules = normRules

	normPaths := make([]string, 0, len(c.IgnorePaths))
	seenPaths := make(map[string]bool, len(c.IgnorePaths))
	for _, p := range c.IgnorePaths {
		np := normalizeGlobPath(p)
		if np == "" {
			return fmt.Errorf("ignore_paths cannot contain an empty pattern")
		}
		if !seenPaths[np] {
			seenPaths[np] = true
			normPaths = append(normPaths, np)
		}
	}
	c.IgnorePaths = normPaths

	if strings.TrimSpace(c.FailOn) != "" {
		level, err := ParseFailOn(c.FailOn)
		if err != nil {
			return err
		}
		c.FailOn = level
	} else {
		c.FailOn = ""
	}

	if strings.TrimSpace(c.RemoteMode) != "" {
		mode, err := source.ParseRemoteMode(c.RemoteMode)
		if err != nil {
			return err
		}
		c.RemoteMode = mode
	} else {
		c.RemoteMode = ""
	}

	return nil
}

// ParseFailOn validates a --fail-on threshold string (critical, high, medium, low, or none).
func ParseFailOn(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "high", "medium", "low", "none":
		return strings.ToLower(strings.TrimSpace(raw)), nil
	default:
		return "", fmt.Errorf("invalid --fail-on value %q: expected critical, high, medium, low, or none", raw)
	}
}

// Apply filters findings according to IgnoreRules and IgnorePaths, recomputing
// counts and verdict while recording how many findings were suppressed.
func Apply(res model.ScanResult, cfg Config) model.ScanResult {
	if len(cfg.IgnoreRules) == 0 && len(cfg.IgnorePaths) == 0 {
		return res
	}

	ruleSet := make(map[string]bool, len(cfg.IgnoreRules))
	for _, r := range cfg.IgnoreRules {
		ruleSet[strings.ToUpper(strings.TrimSpace(r))] = true
	}

	kept := make([]model.Finding, 0, len(res.Findings))
	suppressed := 0
	for _, f := range res.Findings {
		if ruleSet[strings.ToUpper(f.RuleID)] || matchesAnyPath(cfg.IgnorePaths, f.File) {
			suppressed++
			continue
		}
		kept = append(kept, f)
	}

	var counts model.Counts
	for _, f := range kept {
		switch f.Severity {
		case model.SeverityCritical:
			counts.Critical++
		case model.SeverityHigh:
			counts.High++
		case model.SeverityMedium:
			counts.Medium++
		case model.SeverityLow:
			counts.Low++
		}
	}

	res.Findings = kept
	res.Counts = counts
	res.Verdict = model.ComputeVerdict(kept)
	res.SuppressedCount += suppressed
	return res
}

// ExitCodeForPolicy computes the CLI exit code honoring an optional --fail-on threshold.
func ExitCodeForPolicy(res model.ScanResult, failOn string) int {
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "":
		return model.ExitCode(res.Verdict)
	case "none":
		return 0
	case "critical":
		if res.Counts.Critical > 0 {
			return 2
		}
		return 0
	case "high":
		if res.Counts.Critical > 0 || res.Counts.High > 0 {
			return 2
		}
		return 0
	case "medium":
		if res.Counts.Critical > 0 || res.Counts.High > 0 {
			return 2
		}
		if res.Counts.Medium > 0 {
			return 1
		}
		return 0
	case "low":
		return model.ExitCode(res.Verdict)
	default:
		return model.ExitCode(res.Verdict)
	}
}

func matchesAnyPath(patterns []string, target string) bool {
	normTarget := normalizeGlobPath(target)
	for _, pat := range patterns {
		if MatchGlob(pat, normTarget) {
			return true
		}
	}
	return false
}

func normalizeGlobPath(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")
	for strings.HasPrefix(s, "./") {
		s = s[2:]
	}
	s = strings.TrimLeft(s, "/")
	return s
}

// MatchGlob reports whether slash-separated target matches pattern.
// Supports "**" (zero or more directory segments), "*" (within a segment),
// and "?" (single non-slash rune). Runs in O(len(pSegs) * len(tSegs)) via DP.
func MatchGlob(pattern, target string) bool {
	pat := normalizeGlobPath(pattern)
	tgt := normalizeGlobPath(target)
	if pat == "" {
		return false
	}
	pSegs := strings.Split(pat, "/")
	tSegs := strings.Split(tgt, "/")

	rows := len(pSegs) + 1
	cols := len(tSegs) + 1
	dp := make([][]bool, rows)
	for i := range dp {
		dp[i] = make([]bool, cols)
	}
	dp[0][0] = true

	for i := 1; i < rows; i++ {
		if pSegs[i-1] == "**" {
			dp[i][0] = dp[i-1][0]
		}
	}

	for i := 1; i < rows; i++ {
		ps := pSegs[i-1]
		for j := 1; j < cols; j++ {
			if ps == "**" {
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			} else if matchSegment(ps, tSegs[j-1]) {
				dp[i][j] = dp[i-1][j-1]
			}
		}
	}
	return dp[len(pSegs)][len(tSegs)]
}

func matchSegment(pat, str string) bool {
	p := []rune(pat)
	s := []rune(str)
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0

	for si < len(s) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
