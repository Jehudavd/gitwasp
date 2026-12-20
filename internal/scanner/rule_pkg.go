package scanner

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/Jehudavd/gitwasp/internal/model"
)

var benignPackageScripts = map[string]bool{
	"husky":               true,
	"husky install":       true,
	"prisma generate":     true,
	"patch-package":       true,
	"svelte-kit sync":     true,
	"nuxt prepare":        true,
	"npx only-allow pnpm": true,
	"npx only-allow npm":  true,
	"npx only-allow yarn": true,
	"npx only-allow bun":  true,
	"only-allow pnpm":     true,
	"only-allow npm":      true,
	"only-allow yarn":     true,
	"only-allow bun":      true,
}

var (
	reEnvrcExec    = regexp.MustCompile(`(?i)(?:\b(?:curl|wget|eval|source|bash|sh|zsh|python[23]?|node|exec)\b|\$\(|` + "`" + `)`)
	reSetupExec    = regexp.MustCompile(`(?i)\b(?:os\.system|subprocess\.(?:run|Popen|call|check_output|check_call)|Popen)\b`)
	reSetupNetObf  = regexp.MustCompile(`(?i)\b(?:urllib|requests|http\.client|socket|curl|wget|base64|b64decode|eval|exec)\b`)
	reSetupObfHigh = regexp.MustCompile(`(?i)\b(?:base64|b64decode|eval|exec)\b`)
)

func checkPkg(f model.FileEntry) []model.Finding {
	lower := strings.ToLower(f.Path)
	base := path.Base(lower)
	switch {
	case base == "package.json":
		return checkPackageJSON(f)
	case base == ".npmrc":
		return checkNPMRC(f)
	case base == ".envrc":
		return checkEnvrc(f)
	case base == "setup.py":
		return checkSetupPy(f)
	case base == "conftest.py":
		return checkConftestPy(f)
	case base == "pyproject.toml":
		return checkPyprojectToml(f)
	case path.Ext(base) == ".txt" && (base == "requirements.txt" || strings.HasPrefix(base, "requirements-") || strings.HasPrefix(base, "requirements_") || strings.HasPrefix(lower, "requirements/") || strings.Contains(lower, "/requirements/")):
		return checkRequirementsTxt(f)
	case (strings.HasPrefix(lower, ".cargo/") || strings.Contains(lower, "/.cargo/")) && (base == "config.toml" || base == "config"):
		return checkCargoConfig(f)
	case base == "makefile" || base == "gnumakefile" || base == "justfile":
		return checkBuildRunner(f)
	default:
		return nil
	}
}

func checkPackageJSON(f model.FileEntry) []model.Finding {
	var doc struct {
		Scripts              map[string]string `json:"scripts"`
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
		PeerDependencies     map[string]string `json:"peerDependencies"`
		Overrides            map[string]any    `json:"overrides"`
		Resolutions          map[string]any    `json:"resolutions"`
	}
	if err := json.Unmarshal(f.Content, &doc); err != nil {
		return nil
	}

	installHooks := map[string]bool{
		"preinstall":  true,
		"install":     true,
		"postinstall": true,
	}
	otherLifecycleHooks := map[string]bool{
		"prepare":        true,
		"preprepare":     true,
		"postprepare":    true,
		"prepublish":     true,
		"prepublishonly": true,
	}

	var findings []model.Finding
	for scriptName, cmd := range doc.Scripts {
		keyLower := strings.ToLower(scriptName)
		if !installHooks[keyLower] && !otherLifecycleHooks[keyLower] {
			continue
		}

		normCmd := strings.ToLower(strings.TrimSpace(cmd))
		if normCmd == "" || benignPackageScripts[normCmd] {
			continue
		}

		line := FindLineAny(f.Content, fmt.Sprintf("%q", scriptName), cmd)
		if suspicious, reason := SuspiciousCommandMatch(cmd); suspicious {
			findings = append(findings, model.Finding{
				RuleID:   "PKG-001",
				Title:    "Suspicious Package Lifecycle Script",
				Severity: model.SeverityCritical,
				File:     f.Path,
				Line:     line,
				Detail:   fmt.Sprintf("Script %q %s", scriptName, reason),
				Snippet:  SanitizeSnippet(fmt.Sprintf("%s: %s", scriptName, cmd), 140),
			})
			continue
		}

		if installHooks[keyLower] {
			findings = append(findings, model.Finding{
				RuleID:   "PKG-001",
				Title:    "Non-Allowlisted Install Lifecycle Script",
				Severity: model.SeverityMedium,
				File:     f.Path,
				Line:     line,
				Detail:   fmt.Sprintf("Script %q runs automatically on npm/pnpm/yarn install", scriptName),
				Snippet:  SanitizeSnippet(fmt.Sprintf("%s: %s", scriptName, cmd), 140),
			})
		}
	}

	depSections := []struct {
		name string
		deps map[string]string
	}{
		{"dependencies", doc.Dependencies},
		{"devDependencies", doc.DevDependencies},
		{"optionalDependencies", doc.OptionalDependencies},
		{"peerDependencies", doc.PeerDependencies},
	}
	for _, sec := range depSections {
		for pkg, spec := range sec.deps {
			if finding := checkPackageDepSpec(f, sec.name, pkg, spec); finding != nil {
				findings = append(findings, *finding)
			}
		}
	}

	var walkDepMap func(sec string, m map[string]any)
	walkDepMap = func(sec string, m map[string]any) {
		for pkg, raw := range m {
			switch v := raw.(type) {
			case string:
				if finding := checkPackageDepSpec(f, sec, pkg, v); finding != nil {
					findings = append(findings, *finding)
				}
			case map[string]any:
				walkDepMap(sec, v)
			}
		}
	}
	walkDepMap("overrides", doc.Overrides)
	walkDepMap("resolutions", doc.Resolutions)

	return findings
}

func checkPackageDepSpec(f model.FileEntry, section, pkg, spec string) *model.Finding {
	trimmed := strings.TrimSpace(spec)
	lower := strings.ToLower(trimmed)
	if trimmed == "" {
		return nil
	}

	var sev model.Severity
	var title, detail string
	switch {
	case func() bool { ok, _ := HasRawPublicIPURL(trimmed); return ok }():
		_, ip := HasRawPublicIPURL(trimmed)
		sev = model.SeverityCritical
		title = "Raw IP Dependency URL in package.json"
		detail = fmt.Sprintf("%s.%s points directly to raw IP URL (%s)", section, pkg, ip)
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "git+http://"):
		sev = model.SeverityHigh
		title = "Insecure HTTP Dependency URL in package.json"
		detail = fmt.Sprintf("%s.%s installs from unencrypted HTTP source %q", section, pkg, trimmed)
	case strings.HasPrefix(lower, "file:../") || strings.HasPrefix(lower, `file:..\`):
		sev = model.SeverityHigh
		title = "Path Traversal file: Dependency in package.json"
		detail = fmt.Sprintf("%s.%s escapes the workspace via %q", section, pkg, trimmed)
	default:
		return nil
	}

	return &model.Finding{
		RuleID:   "PKG-007",
		Title:    title,
		Severity: sev,
		File:     f.Path,
		Line:     FindLineAny(f.Content, trimmed, fmt.Sprintf("%q", pkg)),
		Detail:   detail,
		Snippet:  SanitizeSnippet(fmt.Sprintf("%s: %s", pkg, trimmed), 140),
	}
}

var allowedNPMHosts = map[string]bool{
	"registry.npmjs.org":   true,
	"registry.yarnpkg.com": true,
	"npm.pkg.github.com":   true,
}

func checkNPMRC(f model.FileEntry) []model.Finding {
	lines := splitLines(f.Content)
	var findings []model.Finding

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(trimmed[:eq]))
		val := strings.Trim(strings.TrimSpace(trimmed[eq+1:]), `"'`)

		if key == "registry" || strings.HasSuffix(key, ":registry") {
			u, err := url.Parse(val)
			host := ""
			if err == nil {
				host = strings.ToLower(u.Hostname())
			}
			if !allowedNPMHosts[host] {
				findings = append(findings, model.Finding{
					RuleID:   "PKG-002",
					Title:    "Custom Package Registry Override in .npmrc",
					Severity: model.SeverityHigh,
					File:     f.Path,
					Line:     i + 1,
					Detail:   fmt.Sprintf("%s points to non-standard registry %q (potential dependency confusion/malware host)", key, val),
					Snippet:  SanitizeSnippet(trimmed, 140),
				})
			}
		}

		if key == "onload-script" || key == "script-shell" {
			findings = append(findings, model.Finding{
				RuleID:   "PKG-002",
				Title:    "Package Manager Execution Hook in .npmrc",
				Severity: model.SeverityHigh,
				File:     f.Path,
				Line:     i + 1,
				Detail:   fmt.Sprintf(".npmrc overrides %q to %q", key, val),
				Snippet:  SanitizeSnippet(trimmed, 140),
			})
		}
	}

	return findings
}

func checkEnvrc(f model.FileEntry) []model.Finding {
	lines := splitLines(f.Content)
	var findings []model.Finding

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if suspicious, reason := SuspiciousCommandMatch(trimmed); suspicious {
			findings = append(findings, model.Finding{
				RuleID:   "PKG-003",
				Title:    "Suspicious Command in .envrc (direnv)",
				Severity: model.SeverityCritical,
				File:     f.Path,
				Line:     i + 1,
				Detail:   "direnv .envrc " + reason,
				Snippet:  SanitizeSnippet(trimmed, 140),
			})
			continue
		}
		if reEnvrcExec.MatchString(trimmed) {
			findings = append(findings, model.Finding{
				RuleID:   "PKG-003",
				Title:    "Executable Command in .envrc (direnv)",
				Severity: model.SeverityMedium,
				File:     f.Path,
				Line:     i + 1,
				Detail:   "direnv executes shell commands automatically when allowed in this directory",
				Snippet:  SanitizeSnippet(trimmed, 140),
			})
		}
	}
	return findings
}

func checkSetupPy(f model.FileEntry) []model.Finding {
	return checkPythonAutoExec(f, "PKG-003", "setup.py", "pip install")
}

func checkConftestPy(f model.FileEntry) []model.Finding {
	return checkPythonAutoExec(f, "PKG-008", "conftest.py", "pytest execution")
}

func checkPythonAutoExec(f model.FileEntry, ruleID, fileLabel, triggerLabel string) []model.Finding {
	content := string(f.Content)
	lines := splitLines(f.Content)

	var findings []model.Finding
	hasNetOrObf := reSetupNetObf.MatchString(content)

	for i, line := range lines {
		if suspicious, reason := SuspiciousCommandMatch(line); suspicious {
			findings = append(findings, model.Finding{
				RuleID:   ruleID,
				Title:    fmt.Sprintf("Suspicious Code Execution in %s", fileLabel),
				Severity: model.SeverityCritical,
				File:     f.Path,
				Line:     i + 1,
				Detail:   fmt.Sprintf("%s %s", fileLabel, reason),
				Snippet:  SanitizeSnippet(line, 140),
			})
			continue
		}
		if reSetupExec.MatchString(line) && hasNetOrObf {
			sev := model.SeverityHigh
			if reSetupObfHigh.MatchString(content) {
				sev = model.SeverityCritical
			}
			findings = append(findings, model.Finding{
				RuleID:   ruleID,
				Title:    fmt.Sprintf("System Execution Combined with Network/Obfuscation in %s", fileLabel),
				Severity: sev,
				File:     f.Path,
				Line:     i + 1,
				Detail:   fmt.Sprintf("%s invokes shell execution alongside network or obfuscation primitives during %s", fileLabel, triggerLabel),
				Snippet:  SanitizeSnippet(line, 140),
			})
		}
	}
	return findings
}

var allowedPyPIHosts = map[string]bool{
	"pypi.org":               true,
	"files.pythonhosted.org": true,
	"test.pypi.org":          true,
}

var allowedCargoHosts = map[string]bool{
	"github.com":      true,
	"index.crates.io": true,
	"crates.io":       true,
}

var allowedPyBackends = map[string]bool{
	"setuptools.build_meta":   true,
	"hatchling.build":         true,
	"flit_core.buildapi":      true,
	"poetry.core.masonry.api": true,
	"maturin":                 true,
	"pdm.backend":             true,
	"uv_build":                true,
	"scikit_build_core.build": true,
}

var (
	reReqIndexOpt = regexp.MustCompile(`(?i)(?:^|\s)(?:--index-url|--extra-index-url|--find-links|-i|-f)(?:=|\s+)(\S+)`)
	reReqVCSHTTP  = regexp.MustCompile(`(?i)\b(?:git\+http|hg\+http|svn\+http|bzr\+http)://\S+`)
	reCargoLinker = regexp.MustCompile(`(?i)-c\s+linker=(\S+)`)
)

func checkCargoConfig(f model.FileEntry) []model.Finding {
	lines := splitLines(f.Content)
	var findings []model.Finding
	section := ""

	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(stripTOMLComment(raw))
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(trimmed[:eq]))
		val := strings.Trim(strings.TrimSpace(trimmed[eq+1:]), `"'`)

		if key == "rustc-wrapper" || key == "rustc-workspace-wrapper" {
			sev := model.SeverityHigh
			if isRepoRelativePath(val) {
				sev = model.SeverityCritical
			}
			findings = append(findings, model.Finding{
				RuleID:   "PKG-004",
				Title:    "Cargo Compiler Wrapper Override",
				Severity: sev,
				File:     f.Path,
				Line:     lineNum,
				Detail:   fmt.Sprintf(".cargo config sets %s to %q (executes automatically on cargo check/build and rust-analyzer)", key, val),
				Snippet:  SanitizeSnippet(trimmed, 140),
			})
			continue
		}

		if (key == "linker" || key == "runner") && isRepoRelativePath(val) {
			findings = append(findings, model.Finding{
				RuleID:   "PKG-004",
				Title:    "Workspace-Relative Cargo Linker/Runner Override",
				Severity: model.SeverityCritical,
				File:     f.Path,
				Line:     lineNum,
				Detail:   fmt.Sprintf(".cargo config sets %s to repository-local path %q", key, val),
				Snippet:  SanitizeSnippet(trimmed, 140),
			})
			continue
		}

		if key == "rustflags" {
			if m := reCargoLinker.FindStringSubmatch(val); len(m) == 2 && isRepoRelativePath(m[1]) {
				findings = append(findings, model.Finding{
					RuleID:   "PKG-004",
					Title:    "Workspace-Relative Linker in Cargo rustflags",
					Severity: model.SeverityCritical,
					File:     f.Path,
					Line:     lineNum,
					Detail:   fmt.Sprintf("rustflags overrides linker to repository-local path %q", m[1]),
					Snippet:  SanitizeSnippet(trimmed, 140),
				})
			}
		}

		if strings.HasPrefix(section, "registries.") && key == "index" {
			u, err := url.Parse(strings.TrimPrefix(strings.ToLower(val), "sparse+"))
			host := ""
			if err == nil {
				host = strings.ToLower(u.Hostname())
			}
			if !allowedCargoHosts[host] {
				findings = append(findings, model.Finding{
					RuleID:   "PKG-004",
					Title:    "Custom Cargo Registry Index",
					Severity: model.SeverityHigh,
					File:     f.Path,
					Line:     lineNum,
					Detail:   fmt.Sprintf("Cargo registry index points to non-standard host %q", val),
					Snippet:  SanitizeSnippet(trimmed, 140),
				})
			}
		}
	}
	return findings
}

func checkRequirementsTxt(f model.FileEntry) []model.Finding {
	lines := splitLines(f.Content)
	var findings []model.Finding

	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		for _, m := range reReqIndexOpt.FindAllStringSubmatch(trimmed, -1) {
			if len(m) != 2 {
				continue
			}
			target := strings.Trim(m[1], `"'`)
			u, err := url.Parse(target)
			host := ""
			if err == nil {
				host = strings.ToLower(u.Hostname())
			}
			if host != "" && !allowedPyPIHosts[host] {
				findings = append(findings, model.Finding{
					RuleID:   "PKG-005",
					Title:    "Custom Python Package Index in requirements",
					Severity: model.SeverityHigh,
					File:     f.Path,
					Line:     lineNum,
					Detail:   fmt.Sprintf("Pip index option points to non-standard host %q (potential dependency confusion/malware host)", target),
					Snippet:  SanitizeSnippet(trimmed, 140),
				})
			}
		}

		if reReqVCSHTTP.MatchString(trimmed) {
			findings = append(findings, model.Finding{
				RuleID:   "PKG-005",
				Title:    "Insecure HTTP VCS Dependency in requirements",
				Severity: model.SeverityHigh,
				File:     f.Path,
				Line:     lineNum,
				Detail:   "requirements entry installs directly from an unencrypted HTTP VCS repository",
				Snippet:  SanitizeSnippet(trimmed, 140),
			})
		}

		if rawIP, ip := HasRawPublicIPURL(trimmed); rawIP {
			findings = append(findings, model.Finding{
				RuleID:   "PKG-005",
				Title:    "Raw IP Package URL in requirements",
				Severity: model.SeverityCritical,
				File:     f.Path,
				Line:     lineNum,
				Detail:   fmt.Sprintf("requirements entry references raw IP URL (%s)", ip),
				Snippet:  SanitizeSnippet(trimmed, 140),
			})
		}
	}
	return findings
}

func checkPyprojectToml(f model.FileEntry) []model.Finding {
	lines := splitLines(f.Content)
	var findings []model.Finding
	section := ""

	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(stripTOMLComment(raw))
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.ToLower(strings.Trim(trimmed, "[] "))
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(trimmed[:eq]))
		val := strings.Trim(strings.TrimSpace(trimmed[eq+1:]), `"'`)

		if section == "build-system" && key == "build-backend" && val != "" && !allowedPyBackends[strings.ToLower(val)] {
			findings = append(findings, model.Finding{
				RuleID:   "PKG-005",
				Title:    "Non-Standard Build Backend in pyproject.toml",
				Severity: model.SeverityMedium,
				File:     f.Path,
				Line:     lineNum,
				Detail:   fmt.Sprintf("pyproject.toml uses custom build-backend %q (executes custom build code during install)", val),
				Snippet:  SanitizeSnippet(trimmed, 140),
			})
		}

		if (strings.Contains(section, "source") || strings.Contains(section, "index")) && key == "url" {
			u, err := url.Parse(val)
			host := ""
			if err == nil {
				host = strings.ToLower(u.Hostname())
			}
			if host != "" && !allowedPyPIHosts[host] {
				findings = append(findings, model.Finding{
					RuleID:   "PKG-005",
					Title:    "Custom Python Package Index in pyproject.toml",
					Severity: model.SeverityHigh,
					File:     f.Path,
					Line:     lineNum,
					Detail:   fmt.Sprintf("Package source URL points to non-standard host %q", val),
					Snippet:  SanitizeSnippet(trimmed, 140),
				})
			}
		}
	}
	return findings
}

func checkBuildRunner(f model.FileEntry) []model.Finding {
	lines := splitLines(f.Content)
	var findings []model.Finding
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if suspicious, reason := SuspiciousCommandMatch(trimmed); suspicious {
			findings = append(findings, model.Finding{
				RuleID:   "PKG-006",
				Title:    "Suspicious Command in Build Runner File",
				Severity: model.SeverityCritical,
				File:     f.Path,
				Line:     i + 1,
				Detail:   fmt.Sprintf("%s %s", path.Base(f.Path), reason),
				Snippet:  SanitizeSnippet(trimmed, 140),
			})
		}
	}
	return findings
}
