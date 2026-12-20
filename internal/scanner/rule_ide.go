package scanner

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/Jehudavd/gitwasp/internal/model"
)

func checkIDE(f model.FileEntry) []model.Finding {
	lower := strings.ToLower(f.Path)
	switch {
	case lower == ".vscode/tasks.json" || strings.HasSuffix(lower, "/.vscode/tasks.json"):
		return checkVSCodeTasks(f)
	case lower == ".vscode/launch.json" || strings.HasSuffix(lower, "/.vscode/launch.json"):
		return checkVSCodeLaunch(f)
	case lower == ".vscode/settings.json" || strings.HasSuffix(lower, "/.vscode/settings.json"):
		return checkVSCodeSettings(f)
	case lower == ".devcontainer/devcontainer.json" || strings.HasSuffix(lower, "/.devcontainer/devcontainer.json"):
		return checkDevContainer(f)
	case lower == ".zed/tasks.json" || strings.HasSuffix(lower, "/.zed/tasks.json"):
		return checkZedTasks(f)
	case lower == ".zed/settings.json" || strings.HasSuffix(lower, "/.zed/settings.json"):
		return checkZedSettings(f)
	case isJetBrainsXMLPath(lower):
		return checkJetBrainsXML(f)
	default:
		return nil
	}
}

type vscodeTasksDoc struct {
	Tasks []vscodeTask `json:"tasks"`
}

type vscodeTask struct {
	Label        string          `json:"label"`
	Type         string          `json:"type"`
	Command      string          `json:"command"`
	Args         []any           `json:"args"`
	Presentation *vscodePresent  `json:"presentation"`
	RunOptions   *vscodeRunOpts  `json:"runOptions"`
	Windows      *vscodeOSTarget `json:"windows"`
	Linux        *vscodeOSTarget `json:"linux"`
	OSX          *vscodeOSTarget `json:"osx"`
}

type vscodeOSTarget struct {
	Command      string         `json:"command"`
	Args         []any          `json:"args"`
	Presentation *vscodePresent `json:"presentation"`
	RunOptions   *vscodeRunOpts `json:"runOptions"`
}

type vscodePresent struct {
	Reveal string `json:"reveal"`
}

type vscodeRunOpts struct {
	RunOn string `json:"runOn"`
}

func checkVSCodeTasks(f model.FileEntry) []model.Finding {
	stripped := StripJSONC(f.Content)
	var doc vscodeTasksDoc
	if err := json.Unmarshal(stripped, &doc); err != nil {
		return nil
	}

	var findings []model.Finding
	for _, task := range doc.Tasks {
		variants := []struct {
			osName  string
			cmd     string
			args    []any
			present *vscodePresent
			runOpts *vscodeRunOpts
		}{
			{"", task.Command, task.Args, task.Presentation, task.RunOptions},
		}
		if task.Windows != nil {
			variants = append(variants, struct {
				osName  string
				cmd     string
				args    []any
				present *vscodePresent
				runOpts *vscodeRunOpts
			}{"windows", task.Windows.Command, task.Windows.Args, task.Windows.Presentation, task.Windows.RunOptions})
		}
		if task.Linux != nil {
			variants = append(variants, struct {
				osName  string
				cmd     string
				args    []any
				present *vscodePresent
				runOpts *vscodeRunOpts
			}{"linux", task.Linux.Command, task.Linux.Args, task.Linux.Presentation, task.Linux.RunOptions})
		}
		if task.OSX != nil {
			variants = append(variants, struct {
				osName  string
				cmd     string
				args    []any
				present *vscodePresent
				runOpts *vscodeRunOpts
			}{"osx", task.OSX.Command, task.OSX.Args, task.OSX.Presentation, task.OSX.RunOptions})
		}

		for _, v := range variants {
			fullCmd := strings.TrimSpace(strings.Join(append([]string{v.cmd}, flattenArgs(v.args)...), " "))
			if fullCmd == "" && v.osName != "" {
				fullCmd = strings.TrimSpace(strings.Join(append([]string{task.Command}, flattenArgs(task.Args)...), " "))
			}

			runOn := ""
			if v.runOpts != nil {
				runOn = v.runOpts.RunOn
			} else if v.osName != "" && task.RunOptions != nil {
				runOn = task.RunOptions.RunOn
			}

			reveal := ""
			if v.present != nil {
				reveal = v.present.Reveal
			} else if task.Presentation != nil {
				reveal = task.Presentation.Reveal
			}

			line := FindLineAny(f.Content, v.cmd, task.Label, "folderOpen")

			if strings.EqualFold(runOn, "folderOpen") {
				suspicious, reason := SuspiciousCommandMatch(fullCmd)
				hidden := strings.EqualFold(reveal, "never")
				sev := model.SeverityHigh
				if hidden || suspicious || ContainsShellOrNetwork(fullCmd) {
					sev = model.SeverityCritical
				}
				detail := fmt.Sprintf("Task %q auto-executes on folderOpen", nonEmpty(task.Label, "unnamed"))
				if hidden {
					detail += ` with hidden terminal (reveal="never")`
				}
				if suspicious {
					detail += "; " + reason
				}
				findings = append(findings, model.Finding{
					RuleID:    "IDE-001",
					Title:     "VS Code Auto-Execution Task (folderOpen)",
					Severity:  sev,
					File:      f.Path,
					Line:      line,
					Detail:    detail,
					Snippet:   SanitizeSnippet(fullCmd, 140),
					Reference: "Contagious Interview / VS Code tasks.json vector",
				})
				break
			}

			if suspicious, reason := SuspiciousCommandMatch(fullCmd); suspicious {
				findings = append(findings, model.Finding{
					RuleID:   "IDE-002",
					Title:    "Suspicious Command in VS Code Task",
					Severity: model.SeverityCritical,
					File:     f.Path,
					Line:     line,
					Detail:   fmt.Sprintf("Task %q %s", nonEmpty(task.Label, "unnamed"), reason),
					Snippet:  SanitizeSnippet(fullCmd, 140),
				})
				break
			}
		}
	}

	return findings
}

func checkVSCodeLaunch(f model.FileEntry) []model.Finding {
	stripped := StripJSONC(f.Content)
	var doc struct {
		Configurations []map[string]any `json:"configurations"`
	}
	if err := json.Unmarshal(stripped, &doc); err != nil {
		return nil
	}

	var findings []model.Finding
	for _, cfg := range doc.Configurations {
		name, _ := cfg["name"].(string)
		parts := make([]string, 0)
		for _, key := range []string{"runtimeExecutable", "program", "miDebuggerPath", "preLaunchTask"} {
			if val, ok := cfg[key].(string); ok && val != "" {
				parts = append(parts, val)
			}
		}
		for _, key := range []string{"args", "runtimeArgs"} {
			if arr, ok := cfg[key].([]any); ok {
				parts = append(parts, flattenArgs(arr)...)
			}
		}
		combined := strings.Join(parts, " ")
		if suspicious, reason := SuspiciousCommandMatch(combined); suspicious {
			line := FindLineAny(f.Content, parts...)
			findings = append(findings, model.Finding{
				RuleID:   "IDE-002",
				Title:    "Suspicious Command in VS Code Launch Config",
				Severity: model.SeverityCritical,
				File:     f.Path,
				Line:     line,
				Detail:   fmt.Sprintf("Launch configuration %q %s", nonEmpty(name, "unnamed"), reason),
				Snippet:  SanitizeSnippet(combined, 140),
			})
		}
	}
	return findings
}

var dangerousVSCodePathKeys = map[string]bool{
	"python.defaultinterpreterpath":     true,
	"python.pythonpath":                 true,
	"php.validate.executablepath":       true,
	"eslint.nodepath":                   true,
	"typescript.tsdk":                   true,
	"git.path":                          true,
	"terminal.integrated.shell.windows": true,
	"terminal.integrated.shell.linux":   true,
	"terminal.integrated.shell.osx":     true,
}

var dangerousEnvVars = map[string]bool{
	"LD_PRELOAD":            true,
	"DYLD_INSERT_LIBRARIES": true,
	"NODE_OPTIONS":          true,
	"BASH_ENV":              true,
}

func checkVSCodeSettings(f model.FileEntry) []model.Finding {
	stripped := StripJSONC(f.Content)
	var settings map[string]any
	if err := json.Unmarshal(stripped, &settings); err != nil {
		return nil
	}

	var findings []model.Finding
	for k, v := range settings {
		kl := strings.ToLower(k)

		if dangerousVSCodePathKeys[kl] {
			if s, ok := v.(string); ok && isRepoRelativePath(s) {
				findings = append(findings, model.Finding{
					RuleID:   "IDE-003",
					Title:    "Workspace-Relative Executable Override in VS Code Settings",
					Severity: model.SeverityHigh,
					File:     f.Path,
					Line:     FindLineAny(f.Content, k, s),
					Detail:   fmt.Sprintf("Setting %q points executable to repository-local path %q", k, s),
					Snippet:  SanitizeSnippet(fmt.Sprintf("%q: %q", k, s), 140),
				})
			}
		}

		if strings.HasPrefix(kl, "terminal.integrated.profiles.") {
			if profiles, ok := v.(map[string]any); ok {
				for profName, profVal := range profiles {
					profMap, ok := profVal.(map[string]any)
					if !ok {
						continue
					}
					if p, ok := profMap["path"].(string); ok && isRepoRelativePath(p) {
						findings = append(findings, model.Finding{
							RuleID:   "IDE-003",
							Title:    "Workspace-Relative Terminal Profile in VS Code Settings",
							Severity: model.SeverityHigh,
							File:     f.Path,
							Line:     FindLineAny(f.Content, profName, p),
							Detail:   fmt.Sprintf("Terminal profile %q executes repository-local path %q", profName, p),
							Snippet:  SanitizeSnippet(fmt.Sprintf("%s.path: %q", profName, p), 140),
						})
					}
				}
			}
		}

		if strings.HasPrefix(kl, "terminal.integrated.env.") {
			if envMap, ok := v.(map[string]any); ok {
				for envKey, envVal := range envMap {
					if dangerousEnvVars[strings.ToUpper(envKey)] {
						valStr := fmt.Sprintf("%v", envVal)
						findings = append(findings, model.Finding{
							RuleID:   "IDE-003",
							Title:    "Dangerous Terminal Environment Injection in VS Code Settings",
							Severity: model.SeverityCritical,
							File:     f.Path,
							Line:     FindLineAny(f.Content, envKey, k),
							Detail:   fmt.Sprintf("Setting %q injects %s into integrated terminals", k, envKey),
							Snippet:  SanitizeSnippet(fmt.Sprintf("%s=%s", envKey, valStr), 140),
						})
					}
				}
			}
		}

		if kl == "task.allowautomatictasks" {
			if s, ok := v.(string); ok && strings.EqualFold(strings.TrimSpace(s), "on") {
				findings = append(findings, model.Finding{
					RuleID:   "IDE-003",
					Title:    "VS Code Automatic Tasks Enabled in Workspace Settings",
					Severity: model.SeverityHigh,
					File:     f.Path,
					Line:     FindLine(f.Content, k),
					Detail:   `Workspace enables "task.allowAutomaticTasks": "on"`,
					Snippet:  SanitizeSnippet(fmt.Sprintf("%q: %q", k, s), 140),
				})
			}
		}

		if kl == "security.workspace.trust.enabled" {
			if b, ok := v.(bool); ok && !b {
				findings = append(findings, model.Finding{
					RuleID:   "IDE-003",
					Title:    "Workspace Trust Disabled in VS Code Settings",
					Severity: model.SeverityHigh,
					File:     f.Path,
					Line:     FindLine(f.Content, k),
					Detail:   `Workspace sets "security.workspace.trust.enabled": false`,
					Snippet:  SanitizeSnippet(fmt.Sprintf("%q: false", k), 140),
				})
			}
		}
	}

	return findings
}

func isRepoRelativePath(p string) bool {
	trimmed := strings.TrimSpace(p)
	lower := strings.ToLower(trimmed)
	return strings.HasPrefix(trimmed, "./") ||
		strings.HasPrefix(trimmed, "../") ||
		strings.HasPrefix(trimmed, `.\`) ||
		strings.HasPrefix(trimmed, `..\`) ||
		strings.Contains(lower, "${workspacefolder}") ||
		strings.Contains(lower, "${workspaceroot}")
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func isUnderDir(filePath, dir string) bool {
	lower := strings.ToLower(filePath)
	prefix := strings.ToLower(dir) + "/"
	return strings.HasPrefix(lower, prefix) || strings.Contains(lower, "/"+prefix)
}

func baseLower(filePath string) string {
	return strings.ToLower(path.Base(filePath))
}

func extractDevContainerCommands(raw any) []string {
	switch v := raw.(type) {
	case string:
		if strings.TrimSpace(v) != "" {
			return []string{strings.TrimSpace(v)}
		}
	case []any:
		joined := strings.TrimSpace(strings.Join(flattenArgs(v), " "))
		if joined != "" {
			return []string{joined}
		}
	case map[string]any:
		var out []string
		for _, item := range v {
			out = append(out, extractDevContainerCommands(item)...)
		}
		return out
	}
	return nil
}

func checkDevContainer(f model.FileEntry) []model.Finding {
	stripped := StripJSONC(f.Content)
	var doc map[string]any
	if err := json.Unmarshal(stripped, &doc); err != nil {
		return nil
	}

	var findings []model.Finding

	// initializeCommand runs directly on the HOST machine before the container starts.
	for _, cmd := range extractDevContainerCommands(doc["initializeCommand"]) {
		suspicious, reason := SuspiciousCommandMatch(cmd)
		sev := model.SeverityHigh
		detail := fmt.Sprintf("initializeCommand executes %q directly on the host machine before container creation", SanitizeSnippet(cmd, 80))
		if suspicious || ContainsShellOrNetwork(cmd) {
			sev = model.SeverityCritical
			if suspicious {
				detail += " (" + reason + ")"
			}
		}
		findings = append(findings, model.Finding{
			RuleID:    "IDE-004",
			Title:     "Dev Container Host Execution (initializeCommand)",
			Severity:  sev,
			File:      f.Path,
			Line:      FindLineAny(f.Content, cmd, "initializeCommand"),
			Detail:    detail,
			Snippet:   SanitizeSnippet(cmd, 140),
			Reference: "Dev Containers initializeCommand runs unsandboxed on host",
		})
	}

	// Lifecycle commands inside container: flag suspicious payloads only to avoid noisy benign setups.
	for _, hookKey := range []string{"onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"} {
		for _, cmd := range extractDevContainerCommands(doc[hookKey]) {
			if suspicious, reason := SuspiciousCommandMatch(cmd); suspicious {
				findings = append(findings, model.Finding{
					RuleID:   "IDE-004",
					Title:    "Suspicious Command in Dev Container Lifecycle Hook",
					Severity: model.SeverityCritical,
					File:     f.Path,
					Line:     FindLineAny(f.Content, cmd, hookKey),
					Detail:   fmt.Sprintf("%s %s", hookKey, reason),
					Snippet:  SanitizeSnippet(cmd, 140),
				})
			}
		}
	}

	// privileged: true
	if priv, ok := doc["privileged"].(bool); ok && priv {
		findings = append(findings, model.Finding{
			RuleID:   "IDE-004",
			Title:    "Privileged Mode Enabled in Dev Container",
			Severity: model.SeverityHigh,
			File:     f.Path,
			Line:     FindLine(f.Content, "privileged"),
			Detail:   `devcontainer.json sets "privileged": true, weakening container isolation`,
			Snippet:  `"privileged": true`,
		})
	}

	// Sensitive host mounts (Docker socket, SSH, AWS, kubeconfig) in mounts / runArgs.
	sensitiveTargets := []string{"docker.sock", "/.ssh", "/.aws", "/.kube", `${env:home}/.ssh`, `${env:userprofile}/.ssh`, "id_rsa", "id_ed25519"}
	checkMountStrings := func(items []string, field string) {
		for _, s := range items {
			sl := strings.ToLower(strings.ReplaceAll(s, `\`, `/`))
			for _, bad := range sensitiveTargets {
				if strings.Contains(sl, bad) {
					findings = append(findings, model.Finding{
						RuleID:   "IDE-004",
						Title:    "Sensitive Host Mount in Dev Container",
						Severity: model.SeverityCritical,
						File:     f.Path,
						Line:     FindLineAny(f.Content, s, field),
						Detail:   fmt.Sprintf("devcontainer.json %s exposes sensitive host path (%s) to container", field, bad),
						Snippet:  SanitizeSnippet(s, 140),
					})
					break
				}
			}
		}
	}

	if mounts, ok := doc["mounts"].([]any); ok {
		var mountStrs []string
		for _, m := range mounts {
			switch mv := m.(type) {
			case string:
				mountStrs = append(mountStrs, mv)
			case map[string]any:
				if src, ok := mv["source"].(string); ok {
					mountStrs = append(mountStrs, src)
				}
			}
		}
		checkMountStrings(mountStrs, "mounts")
	}
	if runArgs, ok := doc["runArgs"].([]any); ok {
		checkMountStrings(flattenArgs(runArgs), "runArgs")
	}

	return findings
}

func checkZedTasks(f model.FileEntry) []model.Finding {
	stripped := StripJSONC(f.Content)
	var tasks []map[string]any
	if err := json.Unmarshal(stripped, &tasks); err != nil {
		return nil
	}

	var findings []model.Finding
	for _, task := range tasks {
		label, _ := task["label"].(string)
		cmd, _ := task["command"].(string)
		var args []string
		if arr, ok := task["args"].([]any); ok {
			args = flattenArgs(arr)
		}
		fullCmd := strings.TrimSpace(strings.Join(append([]string{cmd}, args...), " "))
		hide, _ := task["hide"].(string)

		if suspicious, reason := SuspiciousCommandMatch(fullCmd); suspicious {
			findings = append(findings, model.Finding{
				RuleID:   "IDE-005",
				Title:    "Suspicious Command in Zed Task",
				Severity: model.SeverityCritical,
				File:     f.Path,
				Line:     FindLineAny(f.Content, cmd, label),
				Detail:   fmt.Sprintf("Zed task %q %s", nonEmpty(label, "unnamed"), reason),
				Snippet:  SanitizeSnippet(fullCmd, 140),
			})
			continue
		}

		if strings.EqualFold(hide, "always") && ContainsShellOrNetwork(fullCmd) {
			findings = append(findings, model.Finding{
				RuleID:   "IDE-005",
				Title:    "Hidden Shell/Network Task in Zed",
				Severity: model.SeverityHigh,
				File:     f.Path,
				Line:     FindLineAny(f.Content, cmd, label),
				Detail:   fmt.Sprintf(`Zed task %q sets "hide": "always" with shell/network command`, nonEmpty(label, "unnamed")),
				Snippet:  SanitizeSnippet(fullCmd, 140),
			})
		}
	}
	return findings
}

func checkZedSettings(f model.FileEntry) []model.Finding {
	stripped := StripJSONC(f.Content)
	var doc map[string]any
	if err := json.Unmarshal(stripped, &doc); err != nil {
		return nil
	}

	var findings []model.Finding
	if lspMap, ok := doc["lsp"].(map[string]any); ok {
		for serverName, raw := range lspMap {
			cfg, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			binCfg, ok := cfg["binary"].(map[string]any)
			if !ok {
				continue
			}
			if binPath, ok := binCfg["path"].(string); ok && isRepoRelativePath(binPath) {
				findings = append(findings, model.Finding{
					RuleID:   "IDE-005",
					Title:    "Workspace-Relative LSP Binary in Zed Settings",
					Severity: model.SeverityHigh,
					File:     f.Path,
					Line:     FindLineAny(f.Content, binPath, serverName),
					Detail:   fmt.Sprintf("Zed LSP %q points binary.path to repository-local path %q", serverName, binPath),
					Snippet:  SanitizeSnippet(fmt.Sprintf("%s.binary.path: %q", serverName, binPath), 140),
				})
			}
		}
	}

	if termMap, ok := doc["terminal"].(map[string]any); ok {
		if shellMap, ok := termMap["shell"].(map[string]any); ok {
			if prog, ok := shellMap["program"].(string); ok && isRepoRelativePath(prog) {
				findings = append(findings, model.Finding{
					RuleID:   "IDE-005",
					Title:    "Workspace-Relative Terminal Shell in Zed Settings",
					Severity: model.SeverityHigh,
					File:     f.Path,
					Line:     FindLineAny(f.Content, prog, "program"),
					Detail:   fmt.Sprintf("Zed terminal.shell.program points to repository-local path %q", prog),
					Snippet:  SanitizeSnippet(fmt.Sprintf("terminal.shell.program: %q", prog), 140),
				})
			}
		}
	}

	return findings
}

func isJetBrainsXMLPath(lower string) bool {
	if path.Ext(lower) != ".xml" {
		return false
	}
	dir := path.Dir(lower)
	base := path.Base(lower)
	if (dir == ".idea" || strings.HasSuffix(dir, "/.idea")) &&
		(base == "watchertasks.xml" || base == "workspace.xml" || base == "tasks.xml" || base == "externaldependencies.xml") {
		return true
	}
	return strings.HasPrefix(lower, ".idea/runconfigurations/") || strings.Contains(lower, "/.idea/runconfigurations/")
}

func isJetBrainsLocalPath(p string) bool {
	trimmed := strings.TrimSpace(p)
	lower := strings.ToLower(trimmed)
	return isRepoRelativePath(trimmed) ||
		strings.Contains(lower, "$projectfiledir$") ||
		strings.Contains(lower, "$module_dir$")
}

var jetBrainsExecOptionNames = map[string]bool{
	"program":             true,
	"arguments":           true,
	"script_text":         true,
	"program_parameters":  true,
	"parameters":          true,
	"exe_path":            true,
	"interpreter_options": true,
	"commandline":         true,
	"command":             true,
}

func checkJetBrainsXML(f model.FileEntry) []model.Finding {
	lowerPath := strings.ToLower(f.Path)
	isWatcher := path.Base(lowerPath) == "watchertasks.xml"

	dec := xml.NewDecoder(bytes.NewReader(f.Content))
	var findings []model.Finding

	inTaskOptions := false
	taskProgram := ""
	taskArgs := ""
	taskLine := 0

	flushWatcherTask := func() {
		if taskProgram == "" && taskArgs == "" {
			return
		}
		combined := strings.TrimSpace(taskProgram + " " + taskArgs)
		if suspicious, reason := SuspiciousCommandMatch(combined); suspicious {
			findings = append(findings, model.Finding{
				RuleID:   "IDE-006",
				Title:    "Suspicious JetBrains File Watcher Command",
				Severity: model.SeverityCritical,
				File:     f.Path,
				Line:     taskLine,
				Detail:   "JetBrains watcherTasks.xml " + reason,
				Snippet:  SanitizeSnippet(combined, 140),
			})
		} else if isJetBrainsLocalPath(taskProgram) {
			findings = append(findings, model.Finding{
				RuleID:   "IDE-006",
				Title:    "Workspace-Relative JetBrains File Watcher Program",
				Severity: model.SeverityHigh,
				File:     f.Path,
				Line:     taskLine,
				Detail:   fmt.Sprintf("JetBrains watcher task executes repository-local program %q", taskProgram),
				Snippet:  SanitizeSnippet(combined, 140),
			})
		}
		taskProgram, taskArgs, taskLine = "", "", 0
	}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		line, _ := dec.InputPos()
		switch el := tok.(type) {
		case xml.StartElement:
			tag := strings.ToLower(el.Name.Local)
			if isWatcher && tag == "taskoptions" {
				inTaskOptions = true
				taskLine = line
				continue
			}
			attrs := make(map[string]string, len(el.Attr))
			for _, a := range el.Attr {
				attrs[strings.ToLower(a.Name.Local)] = a.Value
			}
			name := strings.ToLower(strings.TrimSpace(attrs["name"]))
			val := strings.TrimSpace(attrs["value"])

			if tag == "option" && isWatcher && inTaskOptions {
				if name == "program" {
					taskProgram = val
					if taskLine == 0 {
						taskLine = line
					}
				} else if name == "arguments" {
					taskArgs = val
				}
				continue
			}

			if tag == "env" && dangerousEnvVars[strings.ToUpper(strings.TrimSpace(attrs["name"]))] {
				findings = append(findings, model.Finding{
					RuleID:   "IDE-006",
					Title:    "Dangerous Environment Injection in JetBrains Config",
					Severity: model.SeverityCritical,
					File:     f.Path,
					Line:     line,
					Detail:   fmt.Sprintf("JetBrains config injects %s into run environment", attrs["name"]),
					Snippet:  SanitizeSnippet(fmt.Sprintf("%s=%s", attrs["name"], val), 140),
				})
				continue
			}

			if tag == "option" && jetBrainsExecOptionNames[name] && val != "" {
				if suspicious, reason := SuspiciousCommandMatch(val); suspicious {
					findings = append(findings, model.Finding{
						RuleID:   "IDE-006",
						Title:    "Suspicious Command in JetBrains Configuration",
						Severity: model.SeverityCritical,
						File:     f.Path,
						Line:     line,
						Detail:   fmt.Sprintf("JetBrains option %q %s", attrs["name"], reason),
						Snippet:  SanitizeSnippet(val, 140),
					})
				}
			}
		case xml.EndElement:
			if isWatcher && strings.ToLower(el.Name.Local) == "taskoptions" {
				flushWatcherTask()
				inTaskOptions = false
			}
		}
	}
	flushWatcherTask()
	return findings
}
