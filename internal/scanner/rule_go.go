package scanner

import (
	"path"
	"strings"

	"github.com/Jehudavd/gitwasp/internal/model"
)

func checkGo(f model.FileEntry) []model.Finding {
	if strings.ToLower(path.Ext(f.Path)) != ".go" {
		return nil
	}

	lines := splitLines(f.Content)
	var findings []model.Finding
	for i, raw := range lines {
		if !strings.HasPrefix(raw, "//go:generate ") && !strings.HasPrefix(raw, "//go:generate\t") {
			continue
		}
		directive := strings.TrimSpace(raw[len("//go:generate"):])
		if directive == "" {
			continue
		}
		if suspicious, reason := SuspiciousCommandMatch(directive); suspicious {
			findings = append(findings, model.Finding{
				RuleID:   "GO-001",
				Title:    "Suspicious //go:generate Directive",
				Severity: model.SeverityCritical,
				File:     f.Path,
				Line:     i + 1,
				Detail:   "//go:generate directive " + reason,
				Snippet:  SanitizeSnippet(raw, 140),
			})
		}
	}
	return findings
}
