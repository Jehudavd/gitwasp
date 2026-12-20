package report_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Jehudavd/gitwasp/internal/model"
	"github.com/Jehudavd/gitwasp/internal/report"
)

func TestWriteHTMLEscapesXSSAndIncludesAdvice(t *testing.T) {
	res := model.ScanResult{
		Target:          `<script>alert("target")</script>`,
		Mode:            "local (zero-execution)",
		FilesScanned:    3,
		FilesSkipped:    1,
		SuppressedCount: 2,
		Verdict:         model.VerdictDanger,
		Notices:         []string{`<b>notice</b>`},
		Counts:          model.Counts{Critical: 1},
		Findings: []model.Finding{
			{
				RuleID:   "IDE-001",
				Title:    "VS Code Auto-Execution Task",
				Severity: model.SeverityCritical,
				File:     ".vscode/tasks.json",
				Line:     4,
				Detail:   `Runs <img src=x onerror=alert(1)>`,
				Snippet:  `</pre><script>alert(2)</script>`,
			},
		},
	}

	var buf bytes.Buffer
	err := report.WriteHTML(&buf, res, "v0.6.0", func(ruleID string) (report.RuleAdvice, bool) {
		if ruleID == "IDE-001" {
			return report.RuleAdvice{
				WhyDangerous: "Executes on folderOpen.",
				Remediation:  "Remove runOn: folderOpen.",
			}, true
		}
		return report.RuleAdvice{}, false
	})
	if err != nil {
		t.Fatalf("WriteHTML failed: %v", err)
	}

	out := buf.String()
	for _, forbidden := range []string{`<script>alert("target")</script>`, `<img src=x onerror=alert(1)>`, `</pre><script>alert(2)</script>`, `<b>notice</b>`} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("unescaped HTML survived in report: %s", forbidden)
		}
	}
	for _, required := range []string{
		`default-src 'none'`,
		`VERDICT: DANGER`,
		`Executes on folderOpen.`,
		`Remove runOn: folderOpen.`,
		`Ignored`,
		`&lt;script&gt;`,
	} {
		if !strings.Contains(out, required) {
			t.Fatalf("expected %q in HTML report", required)
		}
	}
}
