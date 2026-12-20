package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jehudavd/gitwasp/internal/model"
)

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"testdata/**", "testdata/a.js", true},
		{"testdata/**", "testdata/nested/dir/b.json", true},
		{"testdata/**", "src/testdata/a.js", false},
		{"**/*.test.js", "app.test.js", true},
		{"**/*.test.js", "src/deep/app.test.js", true},
		{"**/*.test.js", "src/deep/app.js", false},
		{"scripts/*.sh", "scripts/setup.sh", true},
		{"scripts/*.sh", "scripts/sub/setup.sh", false},
		{"src/?.js", "src/a.js", true},
		{"src/?.js", "src/ab.js", false},
		{`.\.vscode\tasks.json`, `.vscode/tasks.json`, true},
		{"**/fixtures/*.json", "fixtures/sample.json", true},
		{"**/fixtures/*.json", "a/b/fixtures/sample.json", true},
		{"", "anything.go", false},
	}

	for _, tc := range cases {
		if got := MatchGlob(tc.pattern, tc.target); got != tc.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", tc.pattern, tc.target, got, tc.want)
		}
	}
}

func TestLoadStrictValidation(t *testing.T) {
	dir := t.TempDir()

	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, []byte(`{"ignore_rules":["pkg-001"],"ignore_paths":["testdata/**"],"fail_on":"HIGH","remote_mode":"API"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(validPath)
	if err != nil {
		t.Fatalf("Load valid failed: %v", err)
	}
	if len(cfg.IgnoreRules) != 1 || cfg.IgnoreRules[0] != "PKG-001" || cfg.FailOn != "high" || cfg.RemoteMode != "api" {
		t.Fatalf("unexpected normalized config: %+v", cfg)
	}

	badCases := map[string]string{
		"unknown_field": `{"ignore_rule":["PKG-001"]}`,
		"bad_fail_on":   `{"fail_on":"urgent"}`,
		"bad_mode":      `{"remote_mode":"git"}`,
		"empty_rule":    `{"ignore_rules":["  "]}`,
		"trailing_junk": `{"fail_on":"none"} {}`,
	}
	for name, body := range badCases {
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("expected Load error for %s (%s)", name, body)
		}
	}
}

func TestApplyAndExitCodePolicy(t *testing.T) {
	res := model.ScanResult{
		Verdict: model.VerdictDanger,
		Findings: []model.Finding{
			{RuleID: "IDE-001", Severity: model.SeverityCritical, File: ".vscode/tasks.json"},
			{RuleID: "PKG-001", Severity: model.SeverityMedium, File: "package.json"},
			{RuleID: "OBF-002", Severity: model.SeverityHigh, File: "testdata/obf.js"},
		},
		Counts: model.Counts{Critical: 1, High: 1, Medium: 1},
	}

	cfg := Config{
		IgnoreRules: []string{"ide-001"},
		IgnorePaths: []string{"testdata/**"},
	}
	filtered := Apply(res, cfg)
	if filtered.SuppressedCount != 2 {
		t.Fatalf("SuppressedCount = %d, want 2", filtered.SuppressedCount)
	}
	if len(filtered.Findings) != 1 || filtered.Findings[0].RuleID != "PKG-001" {
		t.Fatalf("unexpected kept findings: %+v", filtered.Findings)
	}
	if filtered.Verdict != model.VerdictWarn {
		t.Fatalf("Verdict = %s, want WARN", filtered.Verdict)
	}

	if got := ExitCodeForPolicy(filtered, ""); got != 1 {
		t.Fatalf("default exit code = %d, want 1", got)
	}
	if got := ExitCodeForPolicy(filtered, "high"); got != 0 {
		t.Fatalf("fail-on=high exit code = %d, want 0", got)
	}
	if got := ExitCodeForPolicy(filtered, "medium"); got != 1 {
		t.Fatalf("fail-on=medium exit code = %d, want 1", got)
	}
	if got := ExitCodeForPolicy(res, "none"); got != 0 {
		t.Fatalf("fail-on=none exit code = %d, want 0", got)
	}
	if got := ExitCodeForPolicy(res, "critical"); got != 2 {
		t.Fatalf("fail-on=critical exit code = %d, want 2", got)
	}
	if _, err := ParseFailOn("nope"); err == nil || !strings.Contains(err.Error(), "critical, high, medium, low, or none") {
		t.Fatalf("unexpected ParseFailOn error: %v", err)
	}
}
