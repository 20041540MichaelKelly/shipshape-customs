package checks

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/config"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/registry"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) time.Time { return now.Add(-d) }

const day = 24 * time.Hour

func established(versions map[string]registry.Version) *registry.Package {
	return &registry.Package{Exists: true, Created: ago(3000 * day), Maintainers: 3, RepoURL: "https://github.com/x/y", WeeklyDownloads: 5_000_000, Versions: versions}
}

func engine(reg registry.Client) *Engine {
	return &Engine{Cfg: config.Defaults(), Reg: reg, Now: func() time.Time { return now }}
}

func npmPkg(name, version string) *model.Package {
	return &model.Package{Ecosystem: model.NPM, Name: name, Version: version, Lockfile: "package-lock.json"}
}

func find(fs []model.Finding, rule string) *model.Finding {
	for i := range fs {
		if fs[i].Rule == rule {
			return &fs[i]
		}
	}
	return nil
}

func rulesOf(fs []model.Finding) string {
	var r []string
	for _, f := range fs {
		r = append(r, f.Rule+":"+f.Severity.String())
	}
	return strings.Join(r, " ")
}

// The scenario from the README: an AI agent's PR adds a hallucinated import,
// a fresh axios with a new postinstall hook, and an unpinned action.
func TestScenario(t *testing.T) {
	reg := &registry.Fake{Packages: map[string]*registry.Package{
		"npm:axios": established(map[string]registry.Version{
			"1.7.9": {Published: ago(60 * day)},
			"1.8.0": {Published: ago(5 * time.Hour), InstallScripts: []string{"postinstall: node setup.js"}},
		}),
		"npm:next-auth-session-helper": {Exists: true, Created: ago(3 * day), Maintainers: 1, WeeklyDownloads: 22,
			Versions: map[string]registry.Version{"0.0.3": {Published: ago(3 * day)}}},
		// "next-auth" is declared, so it is never looked up.
	}}
	old, cur := npmPkg("axios", "1.7.9"), npmPkg("axios", "1.8.0")
	in := Input{
		Changes:   []model.Change{{Kind: model.Upgraded, Old: old, New: cur}},
		BasePkgs:  []model.Package{*old},
		HeadPkgs:  []model.Package{*cur},
		Declared:  map[string]map[string]bool{model.NPM: {"axios": true, "next-auth": true, "react": true}},
		Manifests: map[string]bool{model.NPM: true},
		Imports: []model.Import{
			{Ecosystem: model.NPM, Module: "next-auth-session-helper", Package: "next-auth-session-helper", File: "app/lib/session.ts", Line: 3},
			{Ecosystem: model.NPM, Module: "react", Package: "react", File: "app/page.tsx", Line: 1},
			{Ecosystem: model.NPM, Module: "made-up-pdf-kit", Package: "made-up-pdf-kit", File: "app/pdf.ts", Line: 2},
		},
		Workflows: []Workflow{{Path: ".github/workflows/ci.yml", Head: []byte("jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: some-org/setup-pdf@v2\n")}},
	}
	fs := engine(reg).Run(context.Background(), in)

	want := map[string]model.Severity{
		"CUS201": model.Block, // axios 1.8.0 is 5h old
		"CUS301": model.Block, // and adds a postinstall hook
		"CUS202": model.Block, // next-auth-session-helper: 3 days old, 22 downloads, no repo, borrows next-auth? (not popular) -> score 4
		"CUS102": model.Block, // made-up-pdf-kit does not exist
		"CUS401": model.Warn,  // some-org/setup-pdf@v2
	}
	for rule, sev := range want {
		f := find(fs, rule)
		if f == nil {
			t.Fatalf("missing %s; got %s", rule, rulesOf(fs))
		}
		if f.Severity != sev {
			t.Errorf("%s severity %s, want %s", rule, f.Severity, sev)
		}
	}
	if f := find(fs, "CUS201"); !strings.Contains(f.Fix, "Stay on 1.7.9") {
		t.Errorf("cooldown fix should suggest staying on 1.7.9: %q", f.Fix)
	}
	if f := find(fs, "CUS401"); f.Line != 5 || f.File != ".github/workflows/ci.yml" {
		t.Errorf("CUS401 location %s:%d", f.File, f.Line)
	}
	for _, f := range fs {
		if strings.Contains(f.Title, "react") || strings.Contains(f.Package, "actions/checkout") {
			t.Errorf("unexpected finding: %+v", f)
		}
	}
	if fs[0].Severity != model.Block {
		t.Errorf("findings not sorted: %s", rulesOf(fs))
	}
}

func TestAgentModeRaises(t *testing.T) {
	in := Input{
		Workflows: []Workflow{{Path: ".github/workflows/ci.yml", Head: []byte("- uses: foo/bar@main\n")}},
		Agent:     true,
	}
	fs := engine(&registry.Fake{}).Run(context.Background(), in)
	if f := find(fs, "CUS401"); f == nil || f.Severity != model.Block {
		t.Fatalf("agent mode should raise CUS401 to block: %s", rulesOf(fs))
	}
}

func TestAllowListAndExpiry(t *testing.T) {
	in := Input{Workflows: []Workflow{{Path: "w.yml", Head: []byte("- uses: foo/bar@main\n- uses: baz/qux@v1\n")}}}
	e := engine(&registry.Fake{})
	e.Cfg.Allow = []config.Allow{
		{Package: "foo/bar@main", Rule: "CUS401", Until: now.Add(day)},
		{Package: "baz/qux@v1", Rule: "CUS401", Until: now.Add(-day)}, // expired
	}
	fs := e.Run(context.Background(), in)
	var allowed, open int
	for _, f := range fs {
		if f.Allowed {
			allowed++
		} else {
			open++
		}
	}
	if allowed != 1 || open != 1 {
		t.Fatalf("allowed=%d open=%d: %+v", allowed, open, fs)
	}
}

func TestMalwareAndVulns(t *testing.T) {
	p := npmPkg("event-stream", "3.3.6")
	reg := &registry.Fake{
		Packages: map[string]*registry.Package{"npm:event-stream": established(map[string]registry.Version{"3.3.6": {Published: ago(900 * day)}})},
		Advs: map[string][]registry.Advisory{p.ID(): {
			{ID: "MAL-2018-1", Malware: true}, {ID: "GHSA-aaaa-bbbb-cccc"},
		}},
	}
	fs := engine(reg).Run(context.Background(), Input{Changes: []model.Change{{Kind: model.Added, New: p}}, HeadPkgs: []model.Package{*p}})
	if f := find(fs, "CUS204"); f == nil || f.Severity != model.Block {
		t.Fatalf("missing malware block: %s", rulesOf(fs))
	}
	if f := find(fs, "CUS205"); f == nil || !strings.Contains(f.Detail, "GHSA-aaaa-bbbb-cccc") {
		t.Fatalf("missing vuln warning: %s", rulesOf(fs))
	}
}

func TestDependencyConfusionAndSources(t *testing.T) {
	internal := &model.Package{Ecosystem: model.NPM, Name: "@acme/billing", Version: "99.0.0", Lockfile: "package-lock.json",
		Resolved: "https://registry.npmjs.org/@acme/billing/-/billing-99.0.0.tgz"}
	plain := &model.Package{Ecosystem: model.NPM, Name: "thing", Version: "1.0.0", Lockfile: "package-lock.json", Resolved: "http://evil.example/thing.tgz"}
	gitDep := &model.Package{Ecosystem: model.NPM, Name: "gitty", Version: "1.0.0", Lockfile: "package-lock.json", Resolved: "git+ssh://git@github.com/x/gitty.git#abc"}
	e := engine(nil) // offline: these checks need no network
	e.Cfg.InternalScopes = []string{"@acme"}
	fs := e.Run(context.Background(), Input{Changes: []model.Change{
		{Kind: model.Added, New: internal}, {Kind: model.Added, New: plain}, {Kind: model.Added, New: gitDep},
	}})
	if f := find(fs, "CUS206"); f == nil || f.Severity != model.Block {
		t.Fatalf("missing confusion block: %s", rulesOf(fs))
	}
	n := 0
	for _, f := range fs {
		if f.Rule == "CUS405" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("want 2 CUS405 (http + git), got %d: %s", n, rulesOf(fs))
	}
	if find(fs, "CUS900") == nil {
		t.Fatalf("offline run should say registry checks were skipped")
	}
}

func TestIntegrityChanged(t *testing.T) {
	base := model.Package{Ecosystem: model.NPM, Name: "lodash", Version: "4.17.21", Lockfile: "package-lock.json", Integrity: "sha512-original"}
	head := base
	head.Integrity = "sha512-tampered"
	sha1 := base
	sha1.Name, sha1.Integrity = "ms", "sha1-old"
	sha512 := sha1
	sha512.Integrity = "sha512-new" // algorithm upgrade: not tampering
	fs := engine(nil).Run(context.Background(), Input{BasePkgs: []model.Package{base, sha1}, HeadPkgs: []model.Package{head, sha512}})
	if f := find(fs, "CUS404"); f == nil || !strings.Contains(f.Title, "lodash") {
		t.Fatalf("missing integrity block: %s", rulesOf(fs))
	}
	n := 0
	for _, f := range fs {
		if f.Rule == "CUS404" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("algorithm upgrades must not fire: %s", rulesOf(fs))
	}
}

func TestPhantomDependencyAndPythonMissing(t *testing.T) {
	reg := &registry.Fake{Packages: map[string]*registry.Package{}}
	in := Input{
		HeadPkgs:  []model.Package{{Ecosystem: model.NPM, Name: "ms", Version: "2.1.3"}},
		Declared:  map[string]map[string]bool{model.NPM: {"debug": true}, model.PyPI: {"requests": true}},
		Manifests: map[string]bool{model.NPM: true, model.PyPI: true},
		Imports: []model.Import{
			{Ecosystem: model.NPM, Module: "ms", Package: "ms", File: "a.js", Line: 1},
			{Ecosystem: model.NPM, Module: "ms", Package: "ms", File: "b.js", Line: 9},
			{Ecosystem: model.PyPI, Module: "fastpdf_render", Package: "fastpdf-render", File: "api/invoices.py", Line: 4},
			{Ecosystem: model.PyPI, Module: "requests", Package: "requests", File: "api/x.py", Line: 1},
		},
		Normalize: func(eco, n string) string { return strings.ToLower(n) },
	}
	fs := engine(reg).Run(context.Background(), in)
	if f := find(fs, "CUS101"); f == nil || !strings.Contains(f.Title, "and 1 more") {
		t.Fatalf("phantom dependency not grouped: %s", rulesOf(fs))
	}
	if f := find(fs, "CUS102"); f == nil || f.Severity != model.Warn || f.Line != 4 {
		t.Fatalf("python missing package should warn: %s", rulesOf(fs))
	}
}

func TestRegistryFailureIsReported(t *testing.T) {
	p := npmPkg("left-pad", "1.3.0")
	fs := engine(&registry.Fake{Fail: true}).Run(context.Background(), Input{Changes: []model.Change{{Kind: model.Added, New: p}}})
	if f := find(fs, "CUS901"); f == nil || f.Severity != model.Warn {
		t.Fatalf("unreachable registry must not pass silently: %s", rulesOf(fs))
	}
}

func TestPullRequestTargetAndPermissions(t *testing.T) {
	head := []byte(`on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: docker://alpine:3.20
      - uses: org/act@0123456789abcdef0123456789abcdef01234567
`)
	fs := engine(nil).Run(context.Background(), Input{Workflows: []Workflow{{Path: ".github/workflows/pr.yml", Head: head}}})
	for _, rule := range []string{"CUS402", "CUS403", "CUS401"} {
		if find(fs, rule) == nil {
			t.Fatalf("missing %s: %s", rule, rulesOf(fs))
		}
	}
	for _, f := range fs {
		if strings.Contains(f.Package, "org/act@") {
			t.Fatalf("SHA-pinned action flagged: %+v", f)
		}
	}
	// Unchanged lines are not this PR's doing.
	fs = engine(nil).Run(context.Background(), Input{Workflows: []Workflow{{Path: "w.yml", Head: head, Base: head}}})
	if len(fs) != 0 {
		t.Fatalf("unchanged workflow produced findings: %s", rulesOf(fs))
	}
}

func TestCooldownSuggestsOlderVersionForNewPackage(t *testing.T) {
	reg := &registry.Fake{Packages: map[string]*registry.Package{
		"npm:zod": established(map[string]registry.Version{
			"3.23.8":       {Published: ago(200 * day)},
			"3.24.0-beta1": {Published: ago(20 * day)},
			"3.24.0":       {Published: ago(2 * time.Hour)},
		}),
	}}
	p := npmPkg("zod", "3.24.0")
	fs := engine(reg).Run(context.Background(), Input{Changes: []model.Change{{Kind: model.Added, New: p}}})
	f := find(fs, "CUS201")
	if f == nil || !strings.Contains(f.Fix, "zod@3.23.8") {
		t.Fatalf("expected suggestion of 3.23.8: %+v", f)
	}
}

func TestLookalike(t *testing.T) {
	cases := map[string]string{
		"reacct": "react", "lodahs": "lodash", "expres": "express", "react-dom": "",
		"reactdom": "react-dom", "@evil/lodash": "lodash", "@types/lodash": "", "requests": "",
		"axois": "axios", "colors": "", "left-pad": "",
	}
	for name, want := range cases {
		got, _ := lookalike(model.NPM, name)
		if name == "requests" {
			got, _ = lookalike(model.PyPI, name)
		}
		if got != want {
			t.Errorf("lookalike(%q) = %q, want %q", name, got, want)
		}
	}
	if m, k := lookalike(model.PyPI, "reqeusts"); m != "requests" || k != "typo" {
		t.Errorf("reqeusts -> %q %q", m, k)
	}
	if m, k := lookalike(model.NPM, "next-auth-session-helper"); m != "" && k != "combo" {
		t.Errorf("combo detection: %q %q", m, k)
	}
}

// An import that never runs cannot fail, but a made-up name is still a trap for
// whoever installs it.
func TestTypeOnlyImportsNeedNoDeclaration(t *testing.T) {
	run := func(ims ...model.Import) string {
		reg := &registry.Fake{Packages: map[string]*registry.Package{"pypi:typing-extensions": established(map[string]registry.Version{"4.0": {Published: ago(400 * day)}})}}
		return rulesOf(engine(reg).Run(context.Background(), Input{Declared: map[string]map[string]bool{}, Manifests: map[string]bool{model.PyPI: true}, Imports: ims}))
	}
	te := model.Import{Ecosystem: model.PyPI, Module: "typing_extensions", Package: "typing-extensions", File: "a.py", Line: 3, TypeOnly: true}
	if got := run(te); got != "" {
		t.Errorf("complained about an import that never runs: %s", got)
	}
	real := te
	real.TypeOnly, real.Line = false, 9
	if got := run(te, real); got != "CUS101:warn" {
		t.Errorf("one that does run: got %q", got)
	}
	made := te
	made.Module, made.Package = "made_up_kit", "made-up-kit"
	if got := run(made); got != "CUS102:warn" {
		t.Errorf("a made-up name: got %q", got)
	}
}

// What was missing before the change is not the change's doing, unless the
// change is what took the package away.
func TestImportsThatWereThereBefore(t *testing.T) {
	run := func(was map[string]bool, ims ...model.Import) string {
		reg := &registry.Fake{Packages: map[string]*registry.Package{"npm:lodash": established(map[string]registry.Version{"4.0.0": {Published: ago(400 * day)}})}}
		return rulesOf(engine(reg).Run(context.Background(), Input{Declared: map[string]map[string]bool{}, BaseDeclared: map[string]map[string]bool{model.NPM: was}, Manifests: map[string]bool{model.NPM: true}, Imports: ims}))
	}
	old := model.Import{Ecosystem: model.NPM, Module: "lodash", Package: "lodash", File: "a.js", Line: 3, Old: true}
	if got := run(nil, old); got != "" {
		t.Errorf("blamed for an old import: %s", got)
	}
	if got := run(map[string]bool{"lodash": true}, old); got != "CUS101:warn" {
		t.Errorf("the change removed the package: got %q", got)
	}
	fresh := old
	fresh.Old, fresh.File = false, "b.js"
	if got := run(nil, old, fresh); got != "CUS101:warn" {
		t.Errorf("a new file imports it too: got %q", got)
	}
	listed := fresh
	listed.Listed = true
	if got := run(nil, listed); got != "" {
		t.Errorf("the script lists it: %s", got)
	}
	made := old
	made.Module, made.Package = "made-up-kit", "made-up-kit"
	if got := run(nil, made); got != "CUS102:warn" {
		t.Errorf("an old import of nothing: got %q", got)
	}
	made.Old, made.Listed = false, true
	if got := run(nil, made); got != "CUS102:block" {
		t.Errorf("listed, but does not exist: got %q", got)
	}
	if got := run(nil, model.Import{Ecosystem: model.NPM, Module: "x+1", Computed: true, Old: true}); got != "" {
		t.Errorf("an old computed import: %s", got)
	}
}
