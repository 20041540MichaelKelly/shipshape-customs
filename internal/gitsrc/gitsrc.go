// Package gitsrc reads repository files at the PR base and head.
package gitsrc

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Repo gives access to a repository's head (the working tree) and an optional base ref.
type Repo struct {
	Root    string
	BaseRef string // resolved merge-base commit, or "" for a full scan
}

// Open prepares a repo rooted at dir. base may be a branch, tag or commit;
// an empty base means "scan everything as if it were new".
func Open(dir, base string) (*Repo, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	r := &Repo{Root: abs}
	if base == "" {
		return r, nil
	}
	mb, err := r.git("merge-base", base, "HEAD")
	if err != nil {
		// Shallow clones may lack history for merge-base; fall back to the ref itself.
		if _, err2 := r.git("rev-parse", "--verify", base+"^{commit}"); err2 != nil {
			return nil, fmt.Errorf("cannot resolve base %q (fetch it first, e.g. git fetch origin %s): %v", base, strings.TrimPrefix(base, "origin/"), err)
		}
		mb = base
	}
	r.BaseRef = strings.TrimSpace(mb)
	return r, nil
}

func (r *Repo) git(args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = r.Root
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// HasBase reports whether a base ref is set.
func (r *Repo) HasBase() bool { return r.BaseRef != "" }

// ReadHead reads a repo-relative file from the working tree. Missing = nil, nil.
func (r *Repo) ReadHead(rel string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(r.Root, filepath.FromSlash(rel)))
	if os.IsNotExist(err) {
		return nil, nil
	}
	return b, err
}

// ReadBase reads a repo-relative file at the base ref. Missing (or no base) = nil, nil.
func (r *Repo) ReadBase(rel string) ([]byte, error) {
	if r.BaseRef == "" {
		return nil, nil
	}
	cmd := exec.Command("git", "show", r.BaseRef+":"+rel)
	cmd.Dir = r.Root
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, nil // not present at base
	}
	return out.Bytes(), nil
}

// HeadFiles lists every file in the working tree, skipping .git and ignored prefixes.
func (r *Repo) HeadFiles(ignore []string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(r.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(r.Root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if d.Name() == ".git" || (rel != "." && Ignored(rel+"/", ignore)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !Ignored(rel, ignore) {
			files = append(files, rel)
		}
		return nil
	})
	return files, err
}

// BaseFiles lists every file at the base ref.
func (r *Repo) BaseFiles() ([]string, error) {
	if r.BaseRef == "" {
		return nil, nil
	}
	out, err := r.git("ls-tree", "-r", "--name-only", r.BaseRef)
	if err != nil {
		return nil, err
	}
	return splitLines(out), nil
}

// ChangedFiles lists files that differ between base and the working tree.
// With no base, every head file counts as changed.
func (r *Repo) ChangedFiles(ignore []string) ([]string, error) {
	if r.BaseRef == "" {
		return r.HeadFiles(ignore)
	}
	out, err := r.git("diff", "--name-only", "--diff-filter=ACMR", r.BaseRef)
	if err != nil {
		return nil, err
	}
	// Untracked files are part of the change too when running locally.
	untracked, _ := r.git("ls-files", "--others", "--exclude-standard")
	var files []string
	seen := map[string]bool{}
	for _, f := range append(splitLines(out), splitLines(untracked)...) {
		if !seen[f] && !Ignored(f, ignore) {
			seen[f] = true
			files = append(files, f)
		}
	}
	return files, nil
}

// CommitText returns author names, emails and messages of commits since base,
// used to spot AI-authored changes. Empty with no base.
func (r *Repo) CommitText() string {
	if r.BaseRef == "" {
		return ""
	}
	out, err := r.git("log", "--format=%an <%ae>%n%cn <%ce>%n%B", r.BaseRef+"..HEAD")
	if err != nil {
		return ""
	}
	return out
}

// Ignored reports whether rel starts with (or contains as a directory) any ignore prefix.
func Ignored(rel string, ignore []string) bool {
	for _, p := range ignore {
		if p == "" {
			continue
		}
		if strings.HasPrefix(rel, p) || strings.Contains(rel, "/"+p) {
			return true
		}
	}
	return false
}

func splitLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}
