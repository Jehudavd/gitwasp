package scanner

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/Jehudavd/gitwasp/internal/model"
)

var (
	reGHTriggerPRT    = regexp.MustCompile(`(?i)\bpull_request_target\b`)
	reGHPRHeadRef     = regexp.MustCompile(`(?i)(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)`)
	reGHUntrustedExpr = regexp.MustCompile(`(?i)\$\{\{\s*(?:github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body)|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.message|commits\[[^\]]+\]\.message)|github\.head_ref)\s*\}\}`)
	reGHPermWriteAll  = regexp.MustCompile(`(?i)^\s*permissions\s*:\s*["']?write-all["']?(?:\s*#.*)?$`)
	reGHUsesCheckout  = regexp.MustCompile(`(?i)^\s*(?:-\s*)?uses\s*:\s*["']?actions/checkout@`)
	reGHRunLine       = regexp.MustCompile(`^(\s*)(?:-\s*)?run\s*:\s*(.*)$`)
	reGHRefLine       = regexp.MustCompile(`(?i)^\s*ref\s*:\s*(.*)$`)
)

func checkCI(f model.FileEntry) []model.Finding {
	lower := strings.ToLower(f.Path)
	if !strings.HasPrefix(lower, ".github/workflows/") && !strings.Contains(lower, "/.github/workflows/") {
		return nil
	}
	ext := path.Ext(lower)
	if ext != ".yml" && ext != ".yaml" {
		return nil
	}

	lines := splitLines(f.Content)
	hasPRT := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if reGHTriggerPRT.MatchString(stripInlineYAMLComment(line)) {
			hasPRT = true
			break
		}
	}

	var findings []model.Finding
	inCheckoutWith := false
	checkoutIndent := -1
	inRunBlock := false
	runIndent := -1

	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := leadingSpaces(raw)
		code := stripInlineYAMLComment(raw)

		// Track multi-line run: blocks strictly so env: lines aren't flagged as script injection.
		if inRunBlock {
			if indent > runIndent {
				if m := reGHUntrustedExpr.FindString(code); m != "" {
					findings = append(findings, model.Finding{
						RuleID:    "CI-002",
						Title:     "GitHub Actions Script Injection Risk",
						Severity:  model.SeverityHigh,
						File:      f.Path,
						Line:      lineNum,
						Detail:    fmt.Sprintf("Workflow run block interpolates untrusted event expression %s directly in shell (pass via env: instead)", m),
						Snippet:   SanitizeSnippet(trimmed, 140),
						Reference: "GitHub Actions script injection (pwn-request / untrusted input)",
					})
				}
				continue
			}
			inRunBlock = false
			runIndent = -1
		}

		// Track actions/checkout step to detect pull_request_target + PR head ref.
		if inCheckoutWith {
			if indent > checkoutIndent {
				if hasPRT && reGHRefLine.MatchString(code) && reGHPRHeadRef.MatchString(code) {
					findings = append(findings, model.Finding{
						RuleID:    "CI-001",
						Title:     "Dangerous pull_request_target Checkout (Pwn Request)",
						Severity:  model.SeverityCritical,
						File:      f.Path,
						Line:      lineNum,
						Detail:    "Workflow triggers on pull_request_target and checks out untrusted PR head ref with access to repository secrets/write token",
						Snippet:   SanitizeSnippet(trimmed, 140),
						Reference: "GitHub Actions pwn-request vector",
					})
				}
			} else if strings.HasPrefix(trimmed, "- ") || indent <= checkoutIndent {
				inCheckoutWith = false
				checkoutIndent = -1
			}
		}

		if reGHUsesCheckout.MatchString(code) {
			inCheckoutWith = true
			checkoutIndent = indent
			if strings.HasPrefix(trimmed, "- ") {
				checkoutIndent = indent + 1
			}
		}

		// CI-003: overly broad permissions: write-all
		if reGHPermWriteAll.MatchString(raw) {
			sev := model.SeverityMedium
			if hasPRT {
				sev = model.SeverityHigh
			}
			findings = append(findings, model.Finding{
				RuleID:   "CI-003",
				Title:    "Overly Broad GitHub Actions Permissions (write-all)",
				Severity: sev,
				File:     f.Path,
				Line:     lineNum,
				Detail:   "Workflow grants permissions: write-all instead of explicit least-privilege scopes",
				Snippet:  SanitizeSnippet(trimmed, 140),
			})
		}

		// CI-002: single-line or start of multi-line run: step
		if m := reGHRunLine.FindStringSubmatch(code); len(m) == 3 {
			baseIndent := len(m[1])
			if strings.HasPrefix(trimmed, "- ") {
				baseIndent += 1
			}
			rhs := strings.TrimSpace(m[2])
			if rhs == "|" || rhs == ">" || rhs == "|-" || rhs == ">-" || rhs == "|+" || rhs == ">+" {
				inRunBlock = true
				runIndent = baseIndent
			} else if expr := reGHUntrustedExpr.FindString(rhs); expr != "" {
				findings = append(findings, model.Finding{
					RuleID:    "CI-002",
					Title:     "GitHub Actions Script Injection Risk",
					Severity:  model.SeverityHigh,
					File:      f.Path,
					Line:      lineNum,
					Detail:    fmt.Sprintf("Workflow run command interpolates untrusted event expression %s directly in shell (pass via env: instead)", expr),
					Snippet:   SanitizeSnippet(trimmed, 140),
					Reference: "GitHub Actions script injection (pwn-request / untrusted input)",
				})
			}
		}
	}

	return findings
}

func leadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func stripInlineYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && inDouble && i+1 < len(line) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == '#' && !inSingle && !inDouble {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}
	return line
}
