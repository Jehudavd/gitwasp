package source

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCollectLocalPreservesDirectSubdirContext(t *testing.T) {
	root := t.TempDir()
	targets := map[string]string{
		filepath.Join(".github", "workflows", "ci.yml"):      "name: CI\n",
		filepath.Join(".vscode", "tasks.json"):               "{}\n",
		filepath.Join(".idea", "watcherTasks.xml"):           "<project/>\n",
		filepath.Join(".idea", "runConfigurations", "a.xml"): "<component/>\n",
		filepath.Join(".git", "hooks", "post-checkout"):      "#!/bin/sh\n",
	}
	for rel, body := range targets {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		subdir   string
		wantPath string
	}{
		{filepath.Join(".github", "workflows"), ".github/workflows/ci.yml"},
		{".vscode", ".vscode/tasks.json"},
		{filepath.Join(".idea", "runConfigurations"), ".idea/runconfigurations/a.xml"},
		{filepath.Join(".git", "hooks"), ".git/hooks/post-checkout"},
	}

	for _, tc := range cases {
		files, _, err := CollectLocal(filepath.Join(root, tc.subdir))
		if err != nil {
			t.Fatalf("CollectLocal(%s): %v", tc.subdir, err)
		}
		if len(files) != 1 || files[0].Path != tc.wantPath {
			t.Fatalf("CollectLocal(%s) = %+v, want single file %q", tc.subdir, files, tc.wantPath)
		}
	}
}

func TestIsTargetFileV060Targets(t *testing.T) {
	yes := []string{
		".idea/watcherTasks.xml",
		".idea/runConfigurations/Build.xml",
		"conftest.py",
		"tests/conftest.py",
		"Dockerfile",
		"Dockerfile.dev",
		"app.Dockerfile",
		"compose.yml",
		"docker-compose.yaml",
		"pkg/util.go",
	}
	for _, p := range yes {
		if !IsTargetFile(p) {
			t.Errorf("expected IsTargetFile(%q) == true", p)
		}
	}
	no := []string{
		".idea/misc.xml",
		"README.md",
		"docs/notes.txt",
	}
	for _, p := range no {
		if IsTargetFile(p) {
			t.Errorf("expected IsTargetFile(%q) == false", p)
		}
	}
}
