package scan_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/checks"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/config"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/gitsrc"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/registry"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/report"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/scan"
)

func write(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

const lockTmpl = `{"name":"shop","lockfileVersion":3,"packages":{
 "":{"name":"shop","dependencies":{"fetchwell":"^2.4.0","next-auth":"^4","react":"^18"}},
 "node_modules/fetchwell":{"version":"FW","resolved":"https://registry.npmjs.org/fetchwell/-/fetchwell-FW.tgz","integrity":"sha512-FW"},
 "node_modules/next-auth":{"version":"4.24.10","resolved":"https://registry.npmjs.org/next-auth/-/next-auth-4.24.10.tgz","integrity":"sha512-NA"},
 "node_modules/react":{"version":"18.3.1","resolved":"https://registry.npmjs.org/react/-/react-18.3.1.tgz","integrity":"sha512-R"}
}}`

// A whole PR, end to end: git repo -> Build -> Engine -> reports.
func TestEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	write(t, dir, "package.json", `{"name":"shop","dependencies":{"fetchwell":"^2.4.0","next-auth":"^4","react":"^18"}}`)
	write(t, dir, "package-lock.json", strings.ReplaceAll(lockTmpl, "FW", "2.4.1"))
	write(t, dir, "app/page.tsx", "import React from 'react'\n")
	write(t, dir, "api/requirements.txt", "fastapi==0.115.0\n")
	write(t, dir, "api/main.py", "import fastapi\nimport gone\n")
	write(t, dir, ".github/workflows/ci.yml", "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "base")
	git(t, dir, "checkout", "-q", "-b", "feature")

	// The PR (written by an AI agent).
	write(t, dir, "package-lock.json", strings.ReplaceAll(lockTmpl, "FW", "2.5.0"))
	write(t, dir, "app/lib/session.ts", "import { getServerSession } from 'next-auth'\nimport { refresh } from 'next-auth-session-helper'\n")
	write(t, dir, "api/main.py", "import fastapi\n\nimport gone\nimport fresh\n")
	write(t, dir, "api/invoices.py", "from fastpdf_render import render\nimport fastapi\n")
	write(t, dir, ".github/workflows/ci.yml", "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: some-org/setup-pdf@v2\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "Add auth + PDF invoices\n\nCo-Authored-By: Claude <noreply@anthropic.com>")

	repo, err := gitsrc.Open(dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	in, sum, err := scan.Build(repo, cfg, "auto")
	if err != nil {
		t.Fatal(err)
	}
	if !sum.Agent || sum.Upgraded != 1 || sum.Added != 0 {
		t.Fatalf("summary: %+v", sum)
	}
	for _, im := range in.Imports {
		if want := im.Module == "fastapi" && im.File == "api/main.py" || im.Module == "gone"; im.Old != want {
			t.Errorf("%+v: was it there before? want %v", im, want)
		}
	}
	if !in.BaseDeclared[model.PyPI]["fastapi"] {
		t.Errorf("declared before: %v", in.BaseDeclared)
	}
	if len(in.Workflows) != 1 || sum.SourceFiles != 3 {
		t.Fatalf("changed files: workflows=%d sources=%d", len(in.Workflows), sum.SourceFiles)
	}

	reg, err := registry.LoadFixture(filepath.Join("..", "..", "examples", "demo-registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 3, 31, 15, 0, 0, 0, time.UTC)
	eng := &checks.Engine{Cfg: cfg, Reg: reg, Now: func() time.Time { return now }}
	fs := eng.Run(context.Background(), in)

	got := map[string]model.Severity{}
	for _, f := range fs {
		got[f.Rule] = max(got[f.Rule], f.Severity)
	}
	// Agent mode raises everything one level, so warnings become blocks.
	want := map[string]model.Severity{"CUS201": model.Block, "CUS301": model.Block, "CUS202": model.Block, "CUS102": model.Block, "CUS401": model.Block}
	for rule, sev := range want {
		if got[rule] != sev {
			t.Errorf("%s = %v, want %v (all: %v)", rule, got[rule], sev, got)
		}
	}

	res := report.Result{Version: "test", Findings: fs, Summary: sum, FailOn: model.Block}
	if !res.Failed() {
		t.Fatal("should fail")
	}
	var md, sarif, js bytes.Buffer
	report.Markdown(&md, res)
	if !strings.HasPrefix(md.String(), report.Marker) || !strings.Contains(md.String(), "AI agent mode") {
		t.Fatalf("markdown:\n%s", md.String())
	}
	if err := report.SARIF(&sarif, res); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(sarif.Bytes(), &doc); err != nil || doc["version"] != "2.1.0" {
		t.Fatalf("sarif: %v", err)
	}
	if err := report.JSON(&js, res); err != nil || !json.Valid(js.Bytes()) {
		t.Fatalf("json: %v", err)
	}
}

func TestDetectAgent(t *testing.T) {
	cases := []struct {
		flag, author, commits string
		want                  bool
	}{
		{"auto", "", "Fix bug\n\nCo-Authored-By: Claude <noreply@anthropic.com>", true},
		{"auto", "Copilot", "", true},
		{"auto", "devin-ai-integration[bot]", "", true},
		{"auto", "dependabot[bot]", "Bump x", false},
		{"auto", "michael", "normal commit", false},
		{"false", "Copilot", "", false},
		{"true", "", "", true},
	}
	for _, c := range cases {
		if got, _ := scan.DetectAgent(c.flag, c.author, c.commits); got != c.want {
			t.Errorf("DetectAgent(%q,%q,%q) = %v", c.flag, c.author, c.commits, got)
		}
	}
}
