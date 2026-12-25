package checks

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/config"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/registry"
)

// Workflow is one GitHub Actions workflow file at head (and base, if it existed).
type Workflow struct {
	Path string
	Head []byte
	Base []byte // nil when the file is new or there is no base
}

// Input is everything the engine needs, already extracted from the repo.
type Input struct {
	Changes      []model.Change
	BasePkgs     []model.Package
	HeadPkgs     []model.Package
	Imports      []model.Import             // imports found in changed source files
	Declared     map[string]map[string]bool // ecosystem -> normalised names declared by manifests
	BaseDeclared map[string]map[string]bool // the same, before the change
	Manifests    map[string]bool            // ecosystem -> repo has at least one manifest
	Workflows    []Workflow
	Normalize    func(eco, name string) string
	Agent        bool
	AgentReason  string
}

// Engine runs the checks.
type Engine struct {
	Cfg     config.Config
	Reg     registry.Client // nil = offline
	Now     func() time.Time
	Workers int
}

// Run returns every finding, sorted, with allow-list and agent mode applied.
func (e *Engine) Run(ctx context.Context, in Input) []model.Finding {
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.Workers <= 0 {
		e.Workers = 8
	}
	if in.Normalize == nil {
		in.Normalize = func(_, n string) string { return strings.ToLower(n) }
	}
	r := &run{e: e, in: in, info: map[string]*registry.Package{}, failed: map[string]bool{}}
	r.fetch(ctx)
	r.packageChecks(ctx)
	r.integrity()
	r.importChecks()
	r.pipeline()
	r.system()
	return r.finish()
}

type run struct {
	e        *Engine
	in       Input
	info     map[string]*registry.Package // key: eco:name
	failed   map[string]bool
	findings []model.Finding
}

func (r *run) add(f model.Finding) {
	if rule, ok := RuleByID(f.Rule); ok && f.Layer == "" {
		f.Layer = rule.Layer
	}
	r.findings = append(r.findings, f)
}

// fetch loads registry metadata for every added/changed package and every
// undeclared import, in parallel.
func (r *run) fetch(ctx context.Context) {
	if r.e.Reg == nil {
		return
	}
	want := map[string][2]string{}
	for _, c := range r.in.Changes {
		if c.New != nil {
			want[c.New.Key()] = [2]string{c.New.Ecosystem, c.New.Name}
		}
	}
	for _, im := range r.in.Imports {
		if im.Package != "" && !r.declared(im.Ecosystem, im.Package) && !r.inLock(im.Ecosystem, im.Package) {
			n := r.in.Normalize(im.Ecosystem, im.Package)
			want[im.Ecosystem+":"+n] = [2]string{im.Ecosystem, n}
		}
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var mu sync.Mutex
	var wg sync.WaitGroup
	ch := make(chan string)
	for w := 0; w < r.e.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := range ch {
				p, err := r.e.Reg.Package(ctx, want[k][0], want[k][1])
				mu.Lock()
				if err != nil {
					r.failed[k] = true
				} else {
					r.info[k] = p
				}
				mu.Unlock()
			}
		}()
	}
	for _, k := range keys {
		ch <- k
	}
	close(ch)
	wg.Wait()
}

func (r *run) declared(eco, name string) bool {
	d := r.in.Declared[eco]
	return d != nil && d[r.in.Normalize(eco, name)]
}

// already reports an import that had no package behind it before this change
// either. It is worth fixing, but not this change's doing.
func (r *run) already(im model.Import) bool {
	n := r.in.Normalize(im.Ecosystem, im.Package)
	return im.Old && !r.in.BaseDeclared[im.Ecosystem][n] && !r.holds(r.in.BasePkgs, im.Ecosystem, n)
}

func (r *run) inLock(eco, name string) bool { return r.holds(r.in.HeadPkgs, eco, name) }

func (r *run) holds(pkgs []model.Package, eco, name string) bool {
	n := r.in.Normalize(eco, name)
	for _, p := range pkgs {
		if p.Ecosystem == eco && r.in.Normalize(eco, p.Name) == n {
			return true
		}
	}
	return false
}

// ---- layer 2 and 3: package gate and release diff ----

func (r *run) packageChecks(ctx context.Context) {
	var newPkgs []model.Package
	for _, c := range r.in.Changes {
		if c.New != nil {
			newPkgs = append(newPkgs, *c.New)
		}
	}
	// Dependency confusion and source checks need no network.
	for _, c := range r.in.Changes {
		if c.New != nil {
			r.sourceChecks(*c.New)
		}
	}
	if r.e.Reg == nil || len(newPkgs) == 0 {
		return
	}
	advs, err := r.e.Reg.Advisories(ctx, newPkgs)
	if err != nil {
		r.failed["osv"] = true
	}
	now := r.e.Now()
	cooldown := time.Duration(r.e.Cfg.CooldownHours) * time.Hour

	for _, c := range r.in.Changes {
		if c.New == nil {
			continue
		}
		p := *c.New
		id := p.ID()
		for _, a := range advs[id] {
			if a.Malware {
				r.add(model.Finding{Rule: "CUS204", Severity: model.Block, Package: id, File: p.Lockfile,
					Title:  fmt.Sprintf("%s@%s is known malware (%s)", p.Name, p.Version, a.ID),
					Detail: "OSV lists this package version as malicious: https://osv.dev/vulnerability/" + a.ID,
					Fix:    "Remove it, then rotate every secret available where it was installed (CI tokens, cloud keys, npm/PyPI tokens)."})
			}
		}
		var vulnIDs []string
		for _, a := range advs[id] {
			if !a.Malware {
				vulnIDs = append(vulnIDs, a.ID)
			}
		}
		if len(vulnIDs) > 0 {
			r.add(model.Finding{Rule: "CUS205", Severity: model.Warn, Package: id, File: p.Lockfile,
				Title:  fmt.Sprintf("%s@%s has %d known vulnerabilit%s", p.Name, p.Version, len(vulnIDs), plural(len(vulnIDs), "y", "ies")),
				Detail: "OSV: " + strings.Join(head(vulnIDs, 6), ", ") + ". Customs has not yet checked whether your code reaches the vulnerable functions.",
				Fix:    "Use a fixed version, or add an allow entry with the reason it is not reachable."})
		}

		info, ok := r.info[p.Key()]
		if !ok {
			continue // fetch failed: reported once as CUS901
		}
		if !info.Exists {
			if r.publicSource(p) {
				r.add(model.Finding{Rule: "CUS207", Severity: model.Block, Package: id, File: p.Lockfile,
					Title:  fmt.Sprintf("%s is not on the %s registry", p.Name, p.Ecosystem),
					Detail: "The lockfile pins a package the public registry does not have. Packages are removed when they are malicious, or the lockfile was edited by hand.",
					Fix:    "Find out where this package came from before installing it."})
			}
			continue
		}
		ver, verOK := info.Versions[p.Version]
		if !verOK {
			r.add(model.Finding{Rule: "CUS207", Severity: model.Warn, Package: id, File: p.Lockfile,
				Title:  fmt.Sprintf("%s@%s is not on the registry", p.Name, p.Version),
				Detail: "This version was unpublished or never existed. Unpublishing usually follows a takedown of a malicious release.",
				Fix:    "Pick a version that is still published."})
		} else if ver.Yanked {
			r.add(model.Finding{Rule: "CUS207", Severity: model.Warn, Package: id, File: p.Lockfile,
				Title:  fmt.Sprintf("%s@%s was yanked", p.Name, p.Version),
				Detail: "The maintainers withdrew this release.",
				Fix:    "Pick a version that has not been yanked."})
		}

		if verOK && !ver.Published.IsZero() && cooldown > 0 {
			if age := now.Sub(ver.Published); age < cooldown {
				r.add(model.Finding{Rule: "CUS201", Severity: model.Block, Package: id, File: p.Lockfile,
					Title:  fmt.Sprintf("%s@%s was published %s ago (cooldown is %dh)", p.Name, p.Version, humanAge(age), r.e.Cfg.CooldownHours),
					Detail: "Malicious releases are usually detected and pulled within hours. Brand-new versions are held until the cooldown passes.",
					Fix:    r.cooldownFix(c, info, now, cooldown)})
			}
		}
		if verOK && ver.Deprecated != "" && c.Kind == model.Added {
			r.add(model.Finding{Rule: "CUS208", Severity: model.Info, Package: id, File: p.Lockfile,
				Title:  fmt.Sprintf("%s@%s is deprecated", p.Name, p.Version),
				Detail: "Maintainer notice: " + truncate(ver.Deprecated, 200),
				Fix:    "Prefer the replacement the notice points to."})
		}

		if c.Kind == model.Upgraded && verOK {
			old, oldOK := info.Versions[c.Old.Version]
			if oldOK {
				r.installScriptDiff(p, c.Old.Version, old, ver)
			}
		}

		if c.Kind == model.Added && (c.New.Direct || r.declared(p.Ecosystem, p.Name)) {
			r.newcomer(p, info, ver, "", 0)
		}
	}
}

func (r *run) installScriptDiff(p model.Package, oldVersion string, old, cur registry.Version) {
	id := p.ID()
	if len(cur.InstallScripts) > 0 && len(old.InstallScripts) == 0 {
		sev := model.Block
		if p.Ecosystem == model.PyPI {
			sev = model.Warn // sdist-only releases are less clear-cut than npm hooks
		}
		r.add(model.Finding{Rule: "CUS301", Severity: sev, Package: id, File: p.Lockfile,
			Title:  fmt.Sprintf("%s %s → %s adds install-time code", p.Name, oldVersion, p.Version),
			Detail: "New: " + truncate(strings.Join(cur.InstallScripts, "; "), 240) + ". The previous version ran nothing on install.",
			Fix:    fmt.Sprintf("Stay on %s until you have read the new hook, or install with scripts disabled (npm --ignore-scripts / pnpm onlyBuiltDependencies).", oldVersion)})
		return
	}
	if len(cur.InstallScripts) > 0 && strings.Join(cur.InstallScripts, "\n") != strings.Join(old.InstallScripts, "\n") {
		r.add(model.Finding{Rule: "CUS302", Severity: model.Warn, Package: id, File: p.Lockfile,
			Title:  fmt.Sprintf("%s %s → %s changes its install hook", p.Name, oldVersion, p.Version),
			Detail: "Before: " + truncate(strings.Join(old.InstallScripts, "; "), 120) + " | After: " + truncate(strings.Join(cur.InstallScripts, "; "), 120),
			Fix:    "Read the new hook before accepting the upgrade."})
	}
}

// newcomer scores risk signals for a newly added package. importedAt and line,
// when set, say the package was found through an import rather than a lockfile.
func (r *run) newcomer(p model.Package, info *registry.Package, ver registry.Version, importedAt string, line int) (blocked bool) {
	now := r.e.Now()
	score := 0
	var why []string
	if !info.Created.IsZero() && now.Sub(info.Created) < time.Duration(r.e.Cfg.NewcomerDays)*24*time.Hour {
		score += 2
		why = append(why, fmt.Sprintf("first published %s ago", humanAge(now.Sub(info.Created))))
	}
	if info.WeeklyDownloads >= 0 && info.WeeklyDownloads < r.e.Cfg.MinWeeklyDownloads {
		score++
		why = append(why, fmt.Sprintf("%d downloads last week", info.WeeklyDownloads))
	}
	if info.RepoURL == "" {
		score++
		why = append(why, "no source repository linked")
	}
	if m, kind := lookalike(p.Ecosystem, p.Name); m != "" {
		if kind == "typo" {
			score += 2
			why = append(why, fmt.Sprintf("name is a near-copy of the popular %q", m))
		} else if score >= 2 {
			score++
			why = append(why, fmt.Sprintf("name borrows the popular %q", m))
		}
	}
	if len(ver.InstallScripts) > 0 && score >= 2 {
		score++
		why = append(why, "runs code on install")
	}
	if score < 2 {
		return false
	}
	sev := model.Warn
	if score >= 3 {
		sev = model.Block
	}
	file, title := p.Lockfile, fmt.Sprintf("%s looks risky for a new dependency", p.Name)
	if importedAt != "" {
		file = importedAt
		title = fmt.Sprintf("Imported package %s looks risky", p.Name)
	}
	r.add(model.Finding{Rule: "CUS202", Severity: sev, Package: p.ID(), File: file, Line: line,
		Title:  title,
		Detail: "Signals: " + strings.Join(why, "; ") + ".",
		Fix:    "Confirm this is the package you meant (check the name letter by letter). If an AI assistant suggested it, look up the real package."})
	return sev == model.Block
}

func (r *run) cooldownFix(c model.Change, info *registry.Package, now time.Time, cooldown time.Duration) string {
	if c.Kind == model.Upgraded && c.Old != nil {
		return fmt.Sprintf("Stay on %s for now; this version clears the cooldown in %s.", c.Old.Version,
			humanAge(cooldown-now.Sub(info.Versions[c.New.Version].Published)))
	}
	// Suggest the newest version that is already past the cooldown.
	best := ""
	var bestT time.Time
	for v, meta := range info.Versions {
		if meta.Published.IsZero() || now.Sub(meta.Published) < cooldown || meta.Yanked {
			continue
		}
		if strings.ContainsAny(v, "-+") { // skip prereleases
			continue
		}
		if meta.Published.After(bestT) {
			best, bestT = v, meta.Published
		}
	}
	if best != "" {
		return fmt.Sprintf("Pin %s@%s (published %s ago) until this version clears the cooldown.", c.New.Name, best, humanAge(now.Sub(bestT)))
	}
	return "Wait until the cooldown passes, or add a time-limited allow entry if you have reviewed this release."
}

func (r *run) sourceChecks(p model.Package) {
	id := p.ID()
	if r.isInternal(p) && r.publicSource(p) {
		r.add(model.Finding{Rule: "CUS206", Severity: model.Block, Package: id, File: p.Lockfile,
			Title:  fmt.Sprintf("Internal package %s resolves from a public registry", p.Name),
			Detail: "This name matches your internal_scopes/internal_prefixes but the lockfile resolved it from " + hostOr(p.Resolved, "the public registry") + ".",
			Fix:    "Point this scope at your private registry (.npmrc @scope:registry=... or pip --index-url) and regenerate the lockfile."})
	}
	if p.Resolved == "" {
		return
	}
	res := p.Resolved
	if strings.HasPrefix(res, "git+") || strings.HasPrefix(res, "git:") || strings.HasPrefix(res, "github:") || strings.Contains(res, "codeload.github.com") {
		r.add(model.Finding{Rule: "CUS405", Severity: model.Warn, Package: id, File: p.Lockfile,
			Title:  fmt.Sprintf("%s installs straight from git", p.Name),
			Detail: "Resolved from " + truncate(res, 120) + ". Git sources skip registry malware scanning and can change if not pinned to a commit.",
			Fix:    "Use a registry release, or pin the git URL to a full commit SHA."})
		return
	}
	u, err := url.Parse(res)
	if err != nil || u.Host == "" {
		return
	}
	if u.Scheme == "http" {
		r.add(model.Finding{Rule: "CUS405", Severity: model.Warn, Package: id, File: p.Lockfile,
			Title:  fmt.Sprintf("%s downloads over plain HTTP", p.Name),
			Detail: "Resolved from " + truncate(res, 120) + ". Anyone on the network path can swap the file.",
			Fix:    "Use an https:// registry URL and regenerate the lockfile."})
		return
	}
	if !hostAllowed(u.Host, r.e.Cfg.AllowedRegistries) {
		r.add(model.Finding{Rule: "CUS405", Severity: model.Warn, Package: id, File: p.Lockfile,
			Title:  fmt.Sprintf("%s resolves from %s", p.Name, u.Host),
			Detail: "That host is not in allowed_registries.",
			Fix:    "If this is your private registry, add it to allowed_registries in .customs.yml."})
	}
}

func (r *run) isInternal(p model.Package) bool {
	for _, s := range r.e.Cfg.InternalScopes {
		s = strings.TrimSuffix(s, "/")
		if p.Ecosystem == model.NPM && strings.HasPrefix(p.Name, s+"/") {
			return true
		}
	}
	for _, pre := range r.e.Cfg.InternalPrefixes {
		if strings.HasPrefix(p.Name, r.in.Normalize(p.Ecosystem, pre)) || strings.HasPrefix(p.Name, pre) {
			return true
		}
	}
	return false
}

var publicHosts = []string{"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com", "pypi.org", "files.pythonhosted.org"}

// publicSource reports whether the package came (or would come) from a public registry.
func (r *run) publicSource(p model.Package) bool {
	if p.Resolved == "" {
		return true // lockfile does not say: installers default to the public registry
	}
	u, err := url.Parse(p.Resolved)
	if err != nil || u.Host == "" {
		return false
	}
	return hostAllowed(u.Host, publicHosts)
}

func hostAllowed(host string, allowed []string) bool {
	host = strings.ToLower(host)
	for _, a := range allowed {
		a = strings.ToLower(strings.TrimSpace(a))
		if host == a || strings.HasSuffix(host, "."+a) {
			return true
		}
	}
	return false
}

func hostOr(res, def string) string {
	if u, err := url.Parse(res); err == nil && u.Host != "" {
		return u.Host
	}
	return def
}

// ---- lockfile integrity ----

func (r *run) integrity() {
	type key struct{ lock, id string }
	base := map[key]string{}
	for _, p := range r.in.BasePkgs {
		if p.Integrity != "" {
			base[key{p.Lockfile, p.ID()}] = p.Integrity
		}
	}
	seen := map[key]bool{}
	for _, p := range r.in.HeadPkgs {
		k := key{p.Lockfile, p.ID()}
		old, ok := base[k]
		if !ok || p.Integrity == "" || old == p.Integrity || seen[k] {
			continue
		}
		if algo(old) != algo(p.Integrity) {
			continue // e.g. sha1 upgraded to sha512 by a newer package manager
		}
		seen[k] = true
		r.add(model.Finding{Rule: "CUS404", Severity: model.Block, Package: p.ID(), File: p.Lockfile,
			Title:  fmt.Sprintf("%s@%s has a different integrity hash than before", p.Name, p.Version),
			Detail: "Base: " + truncate(old, 40) + "… Head: " + truncate(p.Integrity, 40) + "… The same published version cannot change contents.",
			Fix:    "Regenerate the lockfile from the registry and compare; do not merge hand-edited hashes."})
	}
}

func algo(h string) string {
	if i := strings.IndexAny(h, "-:"); i > 0 {
		return h[:i]
	}
	return ""
}

// ---- layer 1: imports ----

func (r *run) importChecks() {
	type group struct {
		first model.Import
		count int
	}
	groups := map[string]*group{}
	var order []string
	for _, im := range r.in.Imports {
		switch {
		case im.Old && (im.URL || im.Computed):
			continue
		case im.URL:
			r.add(model.Finding{Rule: "CUS104", Severity: model.Warn, File: im.File, Line: im.Line,
				Title:  "Import from a URL: " + truncate(im.Module, 100),
				Detail: "URL imports are not pinned by any lockfile or checked by any registry.",
				Fix:    "Install the package from the registry and import it by name."})
			continue
		case im.Computed:
			r.add(model.Finding{Rule: "CUS103", Severity: model.Info, File: im.File, Line: im.Line,
				Title:  "Import with a computed name: " + truncate(im.Module, 80),
				Detail: "The module loaded here is decided at runtime, so reviewers and scanners cannot see it.",
				Fix:    "Use a fixed import, or limit the possible names to an explicit list."})
			continue
		}
		if im.Package == "" {
			continue
		}
		k := im.Ecosystem + ":" + r.in.Normalize(im.Ecosystem, im.Package)
		if g, ok := groups[k]; ok {
			if (g.first.TypeOnly || g.first.Listed || r.already(g.first)) && !(im.TypeOnly || im.Listed || r.already(im)) { // the one that runs, and is new, is the one that matters
				g.first = im
			}
			g.count++
			continue
		}
		groups[k] = &group{first: im, count: 1}
		order = append(order, k)
	}

	for _, k := range order {
		g := groups[k]
		im := g.first
		eco, pkg := im.Ecosystem, r.in.Normalize(im.Ecosystem, im.Package)
		more := ""
		if g.count > 1 {
			more = fmt.Sprintf(" (and %d more import%s)", g.count-1, plural(g.count-1, "", "s"))
		}
		if r.declared(eco, pkg) {
			continue
		}
		settled := im.TypeOnly || im.Listed || r.already(im) // nothing for this change to declare
		if r.inLock(eco, pkg) {
			if r.in.Manifests[eco] && !settled {
				r.add(model.Finding{Rule: "CUS101", Severity: model.Warn, Package: eco + ":" + pkg, File: im.File, Line: im.Line,
					Title:  fmt.Sprintf("%s is imported but not declared%s", pkg, more),
					Detail: "It is only installed because another dependency pulls it in, so its version can change or vanish without anyone noticing.",
					Fix:    fmt.Sprintf("Add %s to your manifest with a pinned version.", pkg)})
			}
			continue
		}
		info, ok := r.info[k]
		if !ok {
			continue // offline or fetch failed
		}
		if !info.Exists {
			sev := model.Block
			detail := fmt.Sprintf("There is no %q package on %s. AI assistants often invent plausible names like this, and attackers register them to catch the code that uses them.", pkg, registryName(eco))
			if eco == model.PyPI {
				// Python import names often differ from package names.
				sev = model.Warn
				detail = fmt.Sprintf("No PyPI project is called %q, and it is not a known import name. If an AI wrote this import, the package may not exist; if it does, it is published under another name.", pkg)
			}
			if r.already(im) {
				sev, detail = sev.Lower(), detail+" It was imported before this change too."
			}
			r.add(model.Finding{Rule: "CUS102", Severity: sev, Package: eco + ":" + pkg, File: im.File, Line: im.Line,
				Title:  fmt.Sprintf("Import of a package that does not exist: %s%s", im.Module, more),
				Detail: detail,
				Fix:    "Replace it with the real package and add that package to your manifest. Do not install the made-up name."})
			continue
		}
		blocked := r.newcomer(model.Package{Ecosystem: eco, Name: pkg}, info, registry.Version{}, im.File, im.Line)
		if !blocked && r.in.Manifests[eco] && !settled {
			r.add(model.Finding{Rule: "CUS101", Severity: model.Warn, Package: eco + ":" + pkg, File: im.File, Line: im.Line,
				Title:  fmt.Sprintf("%s is imported but not installed or declared%s", pkg, more),
				Detail: "The package exists, but nothing in this repo installs it, so the code will fail or pick up whatever version is lying around.",
				Fix:    fmt.Sprintf("Add %s to your manifest and lockfile.", pkg)})
		}
	}
}

func registryName(eco string) string {
	if eco == model.PyPI {
		return "PyPI"
	}
	return "npm"
}

// ---- system ----

func (r *run) system() {
	if r.e.Reg == nil {
		if len(r.in.Changes) > 0 || len(r.in.Imports) > 0 {
			r.add(model.Finding{Rule: "CUS900", Severity: model.Info,
				Title:  "Registry checks skipped (offline mode)",
				Detail: "Cooldown, newcomer, malware and install-script checks need registry access.",
				Fix:    "Run without --offline."})
		}
		return
	}
	if len(r.failed) > 0 {
		var names []string
		for k := range r.failed {
			names = append(names, k)
		}
		sort.Strings(names)
		r.add(model.Finding{Rule: "CUS901", Severity: model.Warn,
			Title:  fmt.Sprintf("%d lookup%s failed; those packages were not verified", len(names), plural(len(names), "", "s")),
			Detail: "Unreachable: " + strings.Join(head(names, 8), ", "),
			Fix:    "Re-run the check."})
	}
}

// ---- finishing: allow list, agent mode, strict mode ----

func (r *run) finish() []model.Finding {
	now := r.e.Now()
	for i := range r.findings {
		f := &r.findings[i]
		for _, a := range r.e.Cfg.Allow {
			if a.Matches(f.Rule, f.Package, now) {
				f.Allowed = true
				if a.Reason != "" {
					f.Detail += " Allowed: " + a.Reason
				}
				break
			}
		}
		if f.Allowed || strings.HasPrefix(f.Rule, "CUS9") {
			continue
		}
		if r.e.Cfg.Strict && (f.Rule == "CUS401" || f.Rule == "CUS403" || f.Rule == "CUS405") {
			f.Severity = model.Block
		}
		if r.in.Agent && r.e.Cfg.AgentMode {
			f.Severity = f.Severity.Raise()
		}
	}
	model.SortFindings(r.findings)
	return r.findings
}

// ---- helpers ----

func humanAge(d time.Duration) string {
	switch {
	case d < 0:
		return "0m"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func truncate(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func head(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return append(append([]string{}, s[:n]...), fmt.Sprintf("+%d more", len(s)-n))
}
