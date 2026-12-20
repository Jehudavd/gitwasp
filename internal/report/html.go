package report

import (
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/Jehudavd/gitwasp/internal/model"
)

// RuleAdvice provides optional explanation and remediation strings for a finding's rule ID.
type RuleAdvice struct {
	WhyDangerous string
	Remediation  string
	Targets      string
}

// RuleAdviceFunc resolves RuleAdvice for a given rule ID.
type RuleAdviceFunc func(ruleID string) (RuleAdvice, bool)

type htmlFindingVM struct {
	RuleID       string
	Title        string
	Severity     string
	SeveritySlug string
	Location     string
	Detail       string
	Snippet      string
	Reference    string
	WhyDangerous string
	Remediation  string
	Targets      string
}

type htmlReportVM struct {
	Version         string
	GeneratedAt     string
	Target          string
	Mode            string
	Verdict         string
	VerdictSlug     string
	FilesScanned    int
	FilesSkipped    int
	SuppressedCount int
	Critical        int
	High            int
	Medium          int
	Low             int
	Notices         []string
	Findings        []htmlFindingVM
}

var htmlReportTmpl = template.Must(template.New("gitwasp-report").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<title>gitwasp report — {{.Target}}</title>
<style>
  :root {
    --paper: #f6f5f0;
    --surface: #ffffff;
    --ink: #111318;
    --muted: #5a606d;
    --line: #dfddd4;
    --amber: #d97706;
    --safe: #15803d;
    --safe-bg: #ecfdf3;
    --warn: #b45309;
    --warn-bg: #fffbeb;
    --danger: #b91c1c;
    --danger-bg: #fef2f2;
    --low: #0369a1;
    --low-bg: #f0f9ff;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    --sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--paper);
    color: var(--ink);
    font-family: var(--sans);
    line-height: 1.5;
    padding: 32px 20px 64px;
  }
  .wrap { max-width: 960px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding-bottom: 20px;
    border-bottom: 1px solid var(--line);
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 20px; letter-spacing: -0.02em; }
  .meta { color: var(--muted); font-size: 13px; font-family: var(--mono); }
  .verdict-card {
    margin-top: 24px;
    background: var(--surface);
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 20px 24px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }
  .verdict-badge {
    display: inline-block;
    font-family: var(--mono);
    font-weight: 700;
    font-size: 14px;
    letter-spacing: 0.04em;
    padding: 6px 14px;
    border-radius: 999px;
    border: 1px solid currentColor;
  }
  .verdict-safe { color: var(--safe); background: var(--safe-bg); }
  .verdict-warn { color: var(--warn); background: var(--warn-bg); }
  .verdict-danger { color: var(--danger); background: var(--danger-bg); }
  .target-box { flex: 1; min-width: 240px; }
  .target-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }
  .target-val { font-family: var(--mono); font-size: 14px; word-break: break-all; margin-top: 2px; }
  .stats {
    margin-top: 16px;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(115px, 1fr));
    gap: 10px;
  }
  .stat {
    background: var(--surface);
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 12px 14px;
  }
  .stat .num { font-family: var(--mono); font-size: 22px; font-weight: 700; }
  .stat .lbl { font-size: 12px; color: var(--muted); }
  .num-critical, .num-high { color: var(--danger); }
  .num-medium { color: var(--warn); }
  .num-low { color: var(--low); }
  .notices {
    margin-top: 16px;
    background: var(--warn-bg);
    border: 1px solid #f59e0b;
    border-radius: 10px;
    padding: 12px 16px;
    font-size: 13px;
    color: #78350f;
  }
  .notices ul { margin: 4px 0 0; padding-left: 18px; }
  .section-title {
    margin: 28px 0 12px;
    font-size: 14px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
  }
  .empty {
    background: var(--safe-bg);
    border: 1px solid #bbf7d0;
    color: var(--safe);
    border-radius: 12px;
    padding: 20px 24px;
    font-weight: 500;
  }
  details.finding {
    background: var(--surface);
    border: 1px solid var(--line);
    border-radius: 10px;
    margin-bottom: 10px;
    overflow: hidden;
  }
  details.finding summary {
    list-style: none;
    cursor: pointer;
    padding: 14px 18px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    font-size: 14px;
  }
  details.finding summary::-webkit-details-marker { display: none; }
  .sev {
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 700;
    padding: 2px 8px;
    border-radius: 6px;
    min-width: 72px;
    text-align: center;
  }
  .sev-critical { color: #991b1b; background: #fee2e2; }
  .sev-high { color: var(--danger); background: var(--danger-bg); }
  .sev-medium { color: var(--warn); background: var(--warn-bg); }
  .sev-low { color: var(--low); background: var(--low-bg); }
  .rule-id { font-family: var(--mono); font-weight: 700; color: var(--ink); }
  .f-title { font-weight: 600; flex: 1; min-width: 200px; }
  .f-loc { font-family: var(--mono); font-size: 12px; color: var(--muted); word-break: break-all; }
  .f-body {
    border-top: 1px solid var(--line);
    padding: 14px 18px 16px;
    font-size: 14px;
    background: #fcfcf9;
  }
  .kv {
    display: grid;
    grid-template-columns: 124px 1fr;
    gap: 12px;
    align-items: start;
    margin: 0 0 8px;
  }
  .kv strong {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    padding-top: 2px;
  }
  @media (max-width: 600px) {
    .kv { grid-template-columns: 1fr; gap: 2px; }
  }
  pre.snippet {
    margin: 8px 0 10px;
    background: #111318;
    color: #f4f4f5;
    padding: 10px 14px;
    border-radius: 8px;
    font-family: var(--mono);
    font-size: 12px;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-all;
  }
  footer {
    margin-top: 36px;
    padding-top: 16px;
    border-top: 1px solid var(--line);
    font-size: 12px;
    color: var(--muted);
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 8px;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <svg width="26" height="26" viewBox="0 0 40 40" fill="none" aria-hidden="true">
        <line x1="20" y1="6" x2="20" y2="34" stroke="#111318" stroke-width="2.4" stroke-linecap="round"/>
        <path d="M18 17L7 12L5 19L17 21" fill="#111318" fill-opacity="0.14" stroke="#111318" stroke-width="2" stroke-linejoin="round"/>
        <path d="M22 17L33 12L35 19L23 21" fill="#111318" fill-opacity="0.14" stroke="#111318" stroke-width="2" stroke-linejoin="round"/>
        <circle cx="20" cy="10" r="4" fill="#111318"/>
        <circle cx="20" cy="18" r="4.5" fill="#D97706" stroke="#111318" stroke-width="1.8"/>
        <circle cx="20" cy="26" r="4" fill="#111318"/>
        <path d="M17.5 31L20 37L22.5 31Z" fill="#D97706"/>
      </svg>
      <span>gitwasp</span>
    </div>
    <div class="meta">{{.Version}} · {{.GeneratedAt}}</div>
  </header>

  <section class="verdict-card">
    <div class="target-box">
      <div class="target-label">{{.Mode}}</div>
      <div class="target-val">{{.Target}}</div>
    </div>
    <div class="verdict-badge verdict-{{.VerdictSlug}}">VERDICT: {{.Verdict}}</div>
  </section>

  <section class="stats">
    <div class="stat"><div class="num num-critical">{{.Critical}}</div><div class="lbl">Critical</div></div>
    <div class="stat"><div class="num num-high">{{.High}}</div><div class="lbl">High</div></div>
    <div class="stat"><div class="num num-medium">{{.Medium}}</div><div class="lbl">Medium</div></div>
    <div class="stat"><div class="num num-low">{{.Low}}</div><div class="lbl">Low</div></div>
    <div class="stat"><div class="num">{{.FilesScanned}}</div><div class="lbl">Scanned</div></div>
    <div class="stat"><div class="num">{{.FilesSkipped}}</div><div class="lbl">Skipped</div></div>
    {{if gt .SuppressedCount 0}}
    <div class="stat"><div class="num">{{.SuppressedCount}}</div><div class="lbl">Ignored</div></div>
    {{end}}
  </section>

  {{if .Notices}}
  <div class="notices">
    <strong>Notices</strong>
    <ul>
      {{range .Notices}}<li>{{.}}</li>{{end}}
    </ul>
  </div>
  {{end}}

  <h2 class="section-title">Findings ({{len .Findings}})</h2>
  {{if not .Findings}}
  <div class="empty">No workspace traps, AI hooks, CI risks, or obfuscated payloads detected.</div>
  {{else}}
    {{range .Findings}}
    <details class="finding" {{if or (eq .SeveritySlug "critical") (eq .SeveritySlug "high")}}open{{end}}>
      <summary>
        <span class="sev sev-{{.SeveritySlug}}">{{.Severity}}</span>
        <span class="rule-id">{{.RuleID}}</span>
        <span class="f-title">{{.Title}}</span>
        <span class="f-loc">{{.Location}}</span>
      </summary>
      <div class="f-body">
        <p class="kv"><strong>Detail</strong> {{.Detail}}</p>
        {{if .Snippet}}<pre class="snippet">{{.Snippet}}</pre>{{end}}
        {{if .WhyDangerous}}<p class="kv"><strong>Why it matters</strong> {{.WhyDangerous}}</p>{{end}}
        {{if .Remediation}}<p class="kv"><strong>Remediation</strong> {{.Remediation}}</p>{{end}}
        {{if .Reference}}<p class="kv"><strong>Reference</strong> {{.Reference}}</p>{{end}}
      </div>
    </details>
    {{end}}
  {{end}}

  <footer>
    <span>Generated statically by gitwasp (zero execution, zero external assets)</span>
    <span>Self-contained report · CSP: default-src 'none'</span>
  </footer>
</div>
</body>
</html>
`))

// WriteHTML writes a self-contained, XSS-escaped editorial HTML report to w.
// All dynamic values are auto-escaped via html/template and the document ships
// with a strict default-src 'none' Content-Security-Policy meta tag.
func WriteHTML(w io.Writer, res model.ScanResult, toolVersion string, adviceFn RuleAdviceFunc) error {
	findings := make([]htmlFindingVM, 0, len(res.Findings))
	for _, f := range res.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = f.File + ":" + itoaSimple(f.Line)
			if f.Column > 0 {
				loc += ":" + itoaSimple(f.Column)
			}
		}
		vm := htmlFindingVM{
			RuleID:       f.RuleID,
			Title:        f.Title,
			Severity:     string(f.Severity),
			SeveritySlug: strings.ToLower(string(f.Severity)),
			Location:     loc,
			Detail:       f.Detail,
			Snippet:      f.Snippet,
			Reference:    f.Reference,
		}
		if adviceFn != nil {
			if adv, ok := adviceFn(f.RuleID); ok {
				vm.WhyDangerous = adv.WhyDangerous
				vm.Remediation = adv.Remediation
				vm.Targets = adv.Targets
			}
		}
		findings = append(findings, vm)
	}

	doc := htmlReportVM{
		Version:         strings.TrimSpace(toolVersion),
		GeneratedAt:     time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		Target:          res.Target,
		Mode:            res.Mode,
		Verdict:         string(res.Verdict),
		VerdictSlug:     strings.ToLower(string(res.Verdict)),
		FilesScanned:    res.FilesScanned,
		FilesSkipped:    res.FilesSkipped,
		SuppressedCount: res.SuppressedCount,
		Critical:        res.Counts.Critical,
		High:            res.Counts.High,
		Medium:          res.Counts.Medium,
		Low:             res.Counts.Low,
		Notices:         res.Notices,
		Findings:        findings,
	}
	return htmlReportTmpl.Execute(w, doc)
}

func itoaSimple(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
