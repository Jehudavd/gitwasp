package scanner

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/Jehudavd/gitwasp/internal/model"
)

var (
	reComposePrivileged = regexp.MustCompile(`(?i)^\s*privileged\s*:\s*(?:true|["']true["'])(?:\s*#.*)?$`)
	reDockerAddHTTP     = regexp.MustCompile(`(?i)^ADD\s+(?:--[A-Za-z0-9_-]+=\S+\s+)*http://(\S+)`)
)

func checkContainer(f model.FileEntry) []model.Finding {
	base := strings.ToLower(path.Base(f.Path))
	switch {
	case base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile"):
		return checkDockerfile(f)
	case isComposeBasename(base):
		return checkCompose(f)
	default:
		return nil
	}
}

func isComposeBasename(base string) bool {
	switch base {
	case "compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml":
		return true
	}
	return (strings.HasPrefix(base, "docker-compose.") || strings.HasPrefix(base, "compose.")) &&
		(strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml"))
}

func checkDockerfile(f model.FileEntry) []model.Finding {
	lines := splitLines(f.Content)
	var findings []model.Finding

	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		startLine := i + 1
		logical := trimmed
		for strings.HasSuffix(logical, `\`) && i+1 < len(lines) {
			logical = strings.TrimSuffix(logical, `\`)
			i++
			next := strings.TrimSpace(lines[i])
			if strings.HasPrefix(next, "#") {
				continue
			}
			logical += " " + next
		}

		upper := strings.ToUpper(logical)
		if strings.HasPrefix(upper, "RUN ") || strings.HasPrefix(upper, "RUN\t") {
			cmd := strings.TrimSpace(logical[3:])
			if rawIP, ip := HasRawPublicIPURL(cmd); rawIP {
				findings = append(findings, model.Finding{
					RuleID:   "CTR-001",
					Title:    "Raw IP URL in Dockerfile RUN Instruction",
					Severity: model.SeverityCritical,
					File:     f.Path,
					Line:     startLine,
					Detail:   fmt.Sprintf("Dockerfile RUN fetches or connects to raw public IP (%s)", ip),
					Snippet:  SanitizeSnippet(logical, 140),
				})
				continue
			}
			if rePSEncoded.MatchString(cmd) || rePSIEXCall.MatchString(cmd) ||
				reBufferB64.MatchString(cmd) || reDisguisedAsset.MatchString(cmd) ||
				(reCredAccess.MatchString(cmd) && reNetCmd.MatchString(cmd)) ||
				(reEvalCall.MatchString(cmd) && reAtobCall.MatchString(cmd)) {
				findings = append(findings, model.Finding{
					RuleID:   "CTR-001",
					Title:    "Obfuscated or Credential-Accessing Dockerfile RUN",
					Severity: model.SeverityCritical,
					File:     f.Path,
					Line:     startLine,
					Detail:   "Dockerfile RUN contains obfuscated execution, disguised asset execution, or credential access paired with network commands",
					Snippet:  SanitizeSnippet(logical, 140),
				})
			}
			continue
		}

		if strings.HasPrefix(upper, "ADD ") || strings.HasPrefix(upper, "ADD\t") {
			if rawIP, ip := HasRawPublicIPURL(logical); rawIP {
				findings = append(findings, model.Finding{
					RuleID:   "CTR-001",
					Title:    "Raw IP URL in Dockerfile ADD Instruction",
					Severity: model.SeverityCritical,
					File:     f.Path,
					Line:     startLine,
					Detail:   fmt.Sprintf("Dockerfile ADD downloads from raw public IP (%s)", ip),
					Snippet:  SanitizeSnippet(logical, 140),
				})
			} else if reDockerAddHTTP.MatchString(logical) {
				findings = append(findings, model.Finding{
					RuleID:   "CTR-001",
					Title:    "Insecure HTTP ADD in Dockerfile",
					Severity: model.SeverityMedium,
					File:     f.Path,
					Line:     startLine,
					Detail:   "Dockerfile ADD fetches a remote resource over unencrypted HTTP without transport security",
					Snippet:  SanitizeSnippet(logical, 140),
				})
			}
		}
	}

	return findings
}

func checkCompose(f model.FileEntry) []model.Finding {
	lines := splitLines(f.Content)
	var findings []model.Finding

	hasPriv := false
	privLine := 0
	hasSensitiveMount := false

	inVolumes := false
	volumesIndent := -1

	sensitiveSubstrings := []string{"/.ssh", "/.aws", "/.kube", "id_rsa", "id_ed25519"}

	for i, raw := range lines {
		lineNum := i + 1
		code := stripInlineYAMLComment(raw)
		trimmed := strings.TrimSpace(code)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := leadingSpaces(raw)

		if reComposePrivileged.MatchString(code) {
			hasPriv = true
			if privLine == 0 {
				privLine = lineNum
			}
		}

		if inVolumes {
			if indent <= volumesIndent && !strings.HasPrefix(trimmed, "- ") {
				inVolumes = false
				volumesIndent = -1
			} else {
				lower := strings.ToLower(strings.ReplaceAll(trimmed, `\`, `/`))
				switch {
				case isHostRootBindMount(trimmed):
					hasSensitiveMount = true
					findings = append(findings, model.Finding{
						RuleID:   "CTR-001",
						Title:    "Host Root Filesystem Mount in Compose Config",
						Severity: model.SeverityCritical,
						File:     f.Path,
						Line:     lineNum,
						Detail:   "Compose volume mounts the host root filesystem (/) inside a container",
						Snippet:  SanitizeSnippet(trimmed, 140),
					})
				case strings.Contains(lower, "docker.sock"):
					hasSensitiveMount = true
					findings = append(findings, model.Finding{
						RuleID:   "CTR-001",
						Title:    "Docker Socket Mount in Compose Config",
						Severity: model.SeverityHigh,
						File:     f.Path,
						Line:     lineNum,
						Detail:   "Compose volume exposes docker.sock to the container (grants host-level container control)",
						Snippet:  SanitizeSnippet(trimmed, 140),
					})
				default:
					for _, bad := range sensitiveSubstrings {
						if strings.Contains(lower, bad) {
							hasSensitiveMount = true
							findings = append(findings, model.Finding{
								RuleID:   "CTR-001",
								Title:    "Sensitive Host Credential Mount in Compose Config",
								Severity: model.SeverityCritical,
								File:     f.Path,
								Line:     lineNum,
								Detail:   fmt.Sprintf("Compose volume exposes sensitive host path (%s) inside a container", bad),
								Snippet:  SanitizeSnippet(trimmed, 140),
							})
							break
						}
					}
				}
			}
		}

		if strings.EqualFold(trimmed, "volumes:") {
			inVolumes = true
			volumesIndent = indent
		}
	}

	if hasPriv {
		sev := model.SeverityHigh
		detail := "Compose service enables privileged: true, weakening container isolation"
		if hasSensitiveMount {
			sev = model.SeverityCritical
			detail = "Compose service combines privileged: true with sensitive host mounts (trivial container escape)"
		}
		findings = append(findings, model.Finding{
			RuleID:   "CTR-001",
			Title:    "Privileged Container Mode in Compose Config",
			Severity: sev,
			File:     f.Path,
			Line:     privLine,
			Detail:   detail,
			Snippet:  "privileged: true",
		})
	}

	return findings
}

func isHostRootBindMount(trimmed string) bool {
	s := trimmed
	if strings.HasPrefix(s, "- ") {
		s = strings.TrimSpace(s[2:])
	}
	s = strings.Trim(s, `"'`)
	if strings.HasPrefix(s, "/:") {
		return true
	}
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "source:") && strings.TrimSpace(strings.Trim(lower[len("source:"):], `"' `)) == "/"
}
