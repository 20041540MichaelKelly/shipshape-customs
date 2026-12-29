// Package scan turns a repository into the engine's Input: it finds lockfiles,
// manifests, changed source files and workflows at base and head.
package scan

import (
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/checks"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/config"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/ecosystem"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/ecosystem/npm"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/ecosystem/python"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/gitsrc"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
)

// Adapters returns every supported ecosystem.
func Adapters() []ecosystem.Adapter {
	return []ecosystem.Adapter{npm.Adapter{}, python.Adapter{}}
}

// Summary describes what was scanned, for reports.
type Summary struct {
	Base         string
	Lockfiles    []string
	ChangedFiles int
	SourceFiles  int
	Changes      int
	Added        int
	Upgraded     int
	Agent        bool
	AgentReason  string
	Warnings     []string // parse problems that did not stop the scan
}

// Build reads the repo and prepares the engine input.
func Build(repo *gitsrc.Repo, cfg config.Config, agentFlag string) (checks.Input, Summary, error) {
	adapters := Adapters()
	byName := map[string]ecosystem.Adapter{}
	for _, a := range adapters {
		byName[a.Name()] = a
	}
	sum := Summary{Base: repo.BaseRef}
	in := checks.Input{
		Declared:     map[string]map[string]bool{},
		BaseDeclared: map[string]map[string]bool{},
		Manifests:    map[string]bool{},
		Normalize: func(eco, n string) string {
			if a, ok := byName[eco]; ok {
				return a.Normalize(n)
			}
			return strings.ToLower(n)
		},
	}

	// Lockfiles and manifests may live anywhere except dependency folders.
	structural := withoutTestdata(cfg.IgnorePaths)
	headFiles, err := repo.HeadFiles(structural)
	if err != nil {
		return in, sum, err
	}
	baseFiles, err := repo.BaseFiles()
	if err != nil {
		return in, sum, err
	}

	ownNames := map[string]map[string]bool{}
	for _, a := range adapters {
		eco := a.Name()
		in.Declared[eco] = map[string]bool{}
		ownNames[eco] = map[string]bool{}
		for _, f := range headFiles {
			if !a.IsManifest(f) {
				continue
			}
			data, err := repo.ReadHead(f)
			if err != nil || data == nil {
				continue
			}
			names, own, err := a.ParseManifest(f, data)
			if err != nil {
				sum.Warnings = append(sum.Warnings, err.Error())
				continue
			}
			in.Manifests[eco] = true
			for _, n := range names {
				in.Declared[eco][n] = true
			}
			for _, n := range own {
				ownNames[eco][n] = true
			}
		}
		in.BaseDeclared[eco] = map[string]bool{}
		for _, f := range baseFiles {
			if !a.IsManifest(f) || gitsrc.Ignored(f, structural) {
				continue
			}
			if data, _ := repo.ReadBase(f); data != nil {
				names, _, _ := a.ParseManifest(f, data)
				for _, n := range names {
					in.BaseDeclared[eco][n] = true
				}
			}
		}

		var headPkgs, basePkgs []model.Package
		for _, f := range headFiles {
			if !a.IsLockfile(f) {
				continue
			}
			data, _ := repo.ReadHead(f)
			pk, err := a.ParseLockfile(f, data)
			if err != nil {
				sum.Warnings = append(sum.Warnings, err.Error())
				continue
			}
			sum.Lockfiles = append(sum.Lockfiles, f)
			headPkgs = append(headPkgs, pk...)
		}
		for _, f := range baseFiles {
			if !a.IsLockfile(f) || gitsrc.Ignored(f, structural) {
				continue
			}
			data, _ := repo.ReadBase(f)
			if data == nil {
				continue
			}
			pk, err := a.ParseLockfile(f, data)
			if err != nil {
				continue
			}
			basePkgs = append(basePkgs, pk...)
		}
		// Workspace packages are local code, never registry downloads.
		headPkgs = dropOwn(headPkgs, ownNames[eco], a)
		basePkgs = dropOwn(basePkgs, ownNames[eco], a)
		for i := range headPkgs {
			headPkgs[i].Direct = in.Declared[eco][a.Normalize(headPkgs[i].Name)]
		}
		in.HeadPkgs = append(in.HeadPkgs, headPkgs...)
		in.BasePkgs = append(in.BasePkgs, basePkgs...)

		var changes []model.Change
		if repo.HasBase() {
			changes = ecosystem.Diff(basePkgs, headPkgs)
		} else {
			// Full scan: treat direct dependencies as new so they get the full gate.
			seen := map[string]bool{}
			for i := range headPkgs {
				p := headPkgs[i]
				if p.Direct && !seen[p.ID()] {
					seen[p.ID()] = true
					changes = append(changes, model.Change{Kind: model.Added, New: &p})
				}
			}
		}
		for _, c := range changes {
			switch c.Kind {
			case model.Added:
				sum.Added++
			case model.Upgraded:
				sum.Upgraded++
			}
		}
		in.Changes = append(in.Changes, changes...)
	}
	sum.Changes = len(in.Changes)

	// Imports: only in files this PR changed.
	changed, err := repo.ChangedFiles(cfg.IgnorePaths)
	if err != nil {
		return in, sum, err
	}
	sum.ChangedFiles = len(changed)
	local := localModules(headFiles, ownNames)
	for n := range shortNames(headFiles, repo.ReadHead) {
		local[model.NPM][n] = true
	}
	for _, f := range changed {
		for _, a := range adapters {
			if !a.IsSource(f) {
				continue
			}
			data, err := repo.ReadHead(f)
			if err != nil || data == nil || len(data) > 2<<20 {
				continue
			}
			sum.SourceFiles++
			found := a.ParseImports(f, data, local[a.Name()])
			if before, _ := repo.ReadBase(f); before != nil {
				had := map[string]bool{}
				for _, im := range a.ParseImports(f, before, local[a.Name()]) {
					had[im.Module] = true
				}
				for i := range found {
					found[i].Old = had[found[i].Module]
				}
			}
			in.Imports = append(in.Imports, found...)
		}
	}

	// Workflows changed by this PR.
	for _, f := range changed {
		if !isWorkflow(f) {
			continue
		}
		head, _ := repo.ReadHead(f)
		base, _ := repo.ReadBase(f)
		in.Workflows = append(in.Workflows, checks.Workflow{Path: f, Head: head, Base: base})
	}

	in.Agent, in.AgentReason = DetectAgent(agentFlag, os.Getenv("CUSTOMS_PR_AUTHOR"), repo.CommitText())
	sum.Agent, sum.AgentReason = in.Agent, in.AgentReason
	return in, sum, nil
}

func withoutTestdata(ignore []string) []string {
	var out []string
	for _, p := range ignore {
		if p != "testdata/" {
			out = append(out, p)
		}
	}
	return out
}

func dropOwn(pkgs []model.Package, own map[string]bool, a ecosystem.Adapter) []model.Package {
	if len(own) == 0 {
		return pkgs
	}
	out := pkgs[:0:0]
	for _, p := range pkgs {
		if !own[a.Normalize(p.Name)] {
			out = append(out, p)
		}
	}
	return out
}

// localModules returns, per ecosystem, the import names that refer to code in the repo.
func localModules(files []string, own map[string]map[string]bool) map[string]map[string]bool {
	out := map[string]map[string]bool{model.NPM: {}, model.PyPI: {}}
	for n := range own[model.NPM] {
		out[model.NPM][n] = true
	}
	for _, f := range files {
		if !strings.HasSuffix(f, ".py") {
			continue
		}
		dir, file := path.Split(f)
		out[model.PyPI][strings.TrimSuffix(file, ".py")] = true
		for _, seg := range strings.Split(strings.Trim(dir, "/"), "/") {
			if seg != "" {
				out[model.PyPI][seg] = true
			}
		}
	}
	return out
}

func isWorkflow(f string) bool {
	return strings.HasPrefix(f, ".github/workflows/") && (strings.HasSuffix(f, ".yml") || strings.HasSuffix(f, ".yaml"))
}

// agentMarkers appear in commit trailers, author names and bot logins of AI coding agents.
var agentMarkers = []string{
	"noreply@anthropic.com", "co-authored-by: claude", "generated with [claude code]", "claude[bot]",
	"co-authored-by: copilot", "copilot-swe-agent", "copilot[bot]",
	"devin-ai-integration", "cursoragent", "cursor[bot]", "co-authored-by: cursor",
	"chatgpt-codex-connector", "codex[bot]", "openai codex", "aider:", "co-authored-by: aider",
	"google-labs-jules", "jules[bot]", "sweep-ai", "gemini-code-assist", "amazon-q-developer",
}

// DetectAgent decides whether AI agent mode applies. flag is "auto", "true" or "false".
func DetectAgent(flag, prAuthor, commits string) (bool, string) {
	switch strings.ToLower(flag) {
	case "true", "yes", "1":
		return true, "forced on with --agent"
	case "false", "no", "0":
		return false, ""
	}
	if v := strings.ToLower(os.Getenv("CUSTOMS_AGENT")); v == "true" || v == "1" {
		return true, "CUSTOMS_AGENT=true"
	}
	a := strings.ToLower(prAuthor)
	for _, m := range []string{"copilot", "devin", "claude", "cursor", "codex", "jules", "sweep", "aider", "gemini", "amazon-q"} {
		if strings.Contains(a, m) {
			return true, fmt.Sprintf("PR opened by %s", prAuthor)
		}
	}
	lc := strings.ToLower(commits)
	for _, m := range agentMarkers {
		if strings.Contains(lc, m) {
			return true, fmt.Sprintf("commit metadata mentions %q", m)
		}
	}
	return false, ""
}
