package checks

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
)

var (
	reUses      = regexp.MustCompile(`^\s*(?:-\s*)?uses:\s*['"]?([^'"\s#]+)`)
	reSHA       = regexp.MustCompile(`^[0-9a-f]{40}$`)
	rePRTarget  = regexp.MustCompile(`(?m)^\s*(?:-\s*)?pull_request_target\b|on:\s*\[?[^\n]*\bpull_request_target\b`)
	rePRHeadRef = regexp.MustCompile(`github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/`)
	reWriteAll  = regexp.MustCompile(`(?m)^\s*permissions:\s*write-all\s*$`)
)

// pipeline runs layer 6 over changed GitHub Actions workflow files.
func (r *run) pipeline() {
	for _, wf := range r.in.Workflows {
		baseRefs := map[string]bool{}
		for _, l := range strings.Split(string(wf.Base), "\n") {
			if m := reUses.FindStringSubmatch(l); m != nil {
				baseRefs[m[1]] = true
			}
		}
		for i, l := range strings.Split(string(wf.Head), "\n") {
			m := reUses.FindStringSubmatch(l)
			if m == nil || baseRefs[m[1]] {
				continue // unchanged reference: not this PR's doing
			}
			r.checkUses(wf.Path, i+1, m[1])
		}

		head := string(wf.Head)
		if rePRTarget.MatchString(head) && rePRHeadRef.MatchString(head) {
			wasThere := rePRTarget.Match(wf.Base) && rePRHeadRef.Match(wf.Base)
			if !wasThere {
				r.add(model.Finding{Rule: "CUS402", Severity: model.Block, File: wf.Path, Line: lineOfRegexp(head, rePRHeadRef),
					Title:  "pull_request_target workflow checks out the pull request's code",
					Detail: "This trigger runs with repository secrets and a write token. Checking out the PR head lets anyone who opens a PR from a fork run code with them.",
					Fix:    "Use the pull_request trigger for anything that runs PR code, or split it into an untrusted build and a separate trusted job."})
			}
		}
		if reWriteAll.MatchString(head) && !reWriteAll.Match(wf.Base) {
			r.add(model.Finding{Rule: "CUS403", Severity: model.Warn, File: wf.Path, Line: lineOfRegexp(head, reWriteAll),
				Title:  "Workflow grants write-all permissions",
				Detail: "Every step, including third-party actions and package install scripts, gets a token that can push code and publish releases.",
				Fix:    "Set permissions: contents: read at the top, and grant extra scopes per job only where needed."})
		}
	}
}

func (r *run) checkUses(file string, line int, ref string) {
	if strings.HasPrefix(ref, "./") || strings.HasPrefix(ref, ".\\") {
		return // local action in this repo
	}
	if strings.HasPrefix(ref, "docker://") {
		if !strings.Contains(ref, "@sha256:") {
			r.add(model.Finding{Rule: "CUS401", Severity: model.Warn, Package: ref, File: file, Line: line,
				Title:  "Docker action is not pinned to a digest: " + ref,
				Detail: "Image tags can be re-pushed with different contents.",
				Fix:    "Reference the image as docker://image@sha256:<digest>."})
		}
		return
	}
	name, version, ok := strings.Cut(ref, "@")
	if !ok {
		r.add(model.Finding{Rule: "CUS401", Severity: model.Warn, Package: ref, File: file, Line: line,
			Title:  "Action has no version at all: " + ref,
			Detail: "Without a ref the default branch is used, which changes with every push.",
			Fix:    "Pin to a full 40-character commit SHA."})
		return
	}
	owner := strings.ToLower(strings.Split(name, "/")[0])
	for _, t := range r.e.Cfg.TrustedActionOwners {
		if owner == strings.ToLower(t) {
			return
		}
	}
	if reSHA.MatchString(version) {
		return
	}
	repo := name
	if parts := strings.Split(name, "/"); len(parts) >= 2 {
		repo = parts[0] + "/" + parts[1]
	}
	r.add(model.Finding{Rule: "CUS401", Severity: model.Warn, Package: ref, File: file, Line: line,
		Title:  fmt.Sprintf("Third-party action %s is pinned to %q, not a commit", name, version),
		Detail: "Tags and branches can be moved to new code at any time. That is how tj-actions/changed-files leaked secrets from over 23,000 repositories.",
		Fix:    fmt.Sprintf("Pin it: uses: %s@<40-char SHA> # %s  (find the SHA on the tag's page, or with: git ls-remote https://github.com/%s %s)", name, version, repo, version)})
}

func lineOfRegexp(s string, re *regexp.Regexp) int {
	loc := re.FindStringIndex(s)
	if loc == nil {
		return 0
	}
	return strings.Count(s[:loc[0]], "\n") + 1
}
