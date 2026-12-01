// Package checks runs every Customs defence layer over a PR's changes.
package checks

import "github.com/20041540MichaelKelly/shipshape-customs/internal/model"

// Layer names, matching the README.
const (
	LayerImports  = "imports"
	LayerGate     = "package-gate"
	LayerRelease  = "release-diff"
	LayerPipeline = "pipeline"
	LayerSystem   = "system"
)

// Rule describes one check for docs, SARIF and `customs rules`.
type Rule struct {
	ID       string
	Layer    string
	Name     string
	Default  model.Severity
	Summary  string
	HelpText string
}

// Rules lists every rule Customs can report.
var Rules = []Rule{
	{"CUS101", LayerImports, "undeclared-import", model.Warn,
		"Code imports a package that no manifest declares.",
		"The import only works because another package happens to install it (a phantom dependency), or it was never installed at all. Declare it explicitly so its version is pinned and reviewed."},
	{"CUS102", LayerImports, "import-of-missing-package", model.Block,
		"Code imports a package that does not exist on the registry.",
		"Typical of AI-hallucinated names. Anyone can register the name later and ship malware to everyone who runs this code (slopsquatting). Replace it with the real package."},
	{"CUS103", LayerImports, "computed-import", model.Info,
		"Code imports a module whose name is computed at runtime.",
		"require(variable), import(expr) and importlib.import_module(var) hide what is loaded. Common in plugins, but also used by loaders that fetch malicious code."},
	{"CUS104", LayerImports, "url-import", model.Warn,
		"Code imports a module straight from a URL.",
		"URL imports bypass the lockfile and the registry, so nothing pins or reviews what is downloaded."},
	{"CUS201", LayerGate, "cooldown", model.Block,
		"A version younger than the cooldown window was added.",
		"Most malicious releases are caught and removed within hours. Waiting out a cooldown (default 72 h) blocks them before they reach CI."},
	{"CUS202", LayerGate, "newcomer-package", model.Block,
		"A new dependency has several risk signals: very new, few downloads, look-alike name, no source repo.",
		"Brand-new, unpopular packages with names close to popular ones are the shape of typosquats and slopsquats. Check that this is the package you meant."},
	{"CUS204", LayerGate, "known-malware", model.Block,
		"This version is listed as malicious in OSV.",
		"Remove it and rotate any secrets that were present wherever it was installed."},
	{"CUS205", LayerGate, "known-vulnerability", model.Warn,
		"This version has published vulnerabilities in OSV.",
		"Upgrade to a fixed version, or record why it is not reachable in your code."},
	{"CUS206", LayerGate, "dependency-confusion", model.Block,
		"An internal-looking package name resolves from a public registry.",
		"Attackers publish public packages with your internal names so installers pick theirs. Pin internal scopes to your private registry."},
	{"CUS207", LayerGate, "missing-from-registry", model.Warn,
		"The locked package or version is not on the registry.",
		"Versions disappear when they are unpublished or yanked, often because they were malicious. Find out why before installing it."},
	{"CUS208", LayerGate, "deprecated-version", model.Info,
		"The added version is marked deprecated by its maintainers.",
		"Deprecated versions often carry known flaws. Prefer the version the deprecation notice points to."},
	{"CUS301", LayerRelease, "new-install-script", model.Block,
		"An upgrade adds code that runs automatically on install.",
		"Worms like Shai-Hulud spread by adding preinstall/postinstall hooks to new versions of trusted packages. A hook appearing in a minor update deserves a close look."},
	{"CUS302", LayerRelease, "install-script-changed", model.Warn,
		"An upgrade changes the code that runs on install.",
		"Compare the old and new install hooks before accepting the upgrade."},
	{"CUS401", LayerPipeline, "unpinned-action", model.Warn,
		"A third-party GitHub Action is referenced by a tag or branch, not a commit SHA.",
		"Tags can be moved to malicious commits, as in the tj-actions/changed-files compromise. Pin to a full 40-character commit SHA."},
	{"CUS402", LayerPipeline, "pr-target-checkout", model.Block,
		"A pull_request_target workflow checks out the PR's code.",
		"pull_request_target runs with secrets and write access; checking out untrusted PR code there lets any fork run code with those secrets."},
	{"CUS403", LayerPipeline, "broad-permissions", model.Warn,
		"A workflow grants write-all permissions.",
		"Give each job only the permissions it needs, so a compromised step cannot push code or publish packages."},
	{"CUS404", LayerPipeline, "lockfile-integrity-changed", model.Block,
		"The same package version now has a different integrity hash.",
		"A published version's contents never change. A different hash means the lockfile was edited or the package came from somewhere else."},
	{"CUS405", LayerPipeline, "unexpected-source", model.Warn,
		"A package resolves from an unexpected host, plain HTTP, or a git URL.",
		"Packages outside the allowed registries skip registry-side protections. Add the host to allowed_registries if it is intended."},
	{"CUS900", LayerSystem, "registry-checks-skipped", model.Info,
		"Registry checks were skipped (offline mode).",
		"Run without --offline so new packages can be verified."},
	{"CUS901", LayerSystem, "registry-unreachable", model.Warn,
		"Some packages could not be verified because a registry was unreachable.",
		"Re-run the check. Unverified packages were not cleared."},
}

// RuleByID returns the rule with an id.
func RuleByID(id string) (Rule, bool) {
	for _, r := range Rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}
