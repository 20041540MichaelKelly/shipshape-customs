// Package ecosystem defines the adapter each language plugs in, and the
// language-neutral diff of packages between a PR's base and head.
package ecosystem

import (
	"path"
	"sort"
	"strings"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
)

// Adapter turns one ecosystem's files into packages, declarations and imports.
type Adapter interface {
	// Name is the ecosystem id, e.g. model.NPM.
	Name() string
	// IsLockfile reports whether a repo-relative path is a lockfile this adapter reads.
	IsLockfile(p string) bool
	// ParseLockfile returns every resolved package in a lockfile.
	ParseLockfile(p string, data []byte) ([]model.Package, error)
	// IsManifest reports whether a path declares dependencies (package.json, pyproject.toml...).
	IsManifest(p string) bool
	// ParseManifest returns the dependency names a manifest declares, and any
	// names the manifest itself publishes (workspace / project names).
	ParseManifest(p string, data []byte) (declared []string, own []string, err error)
	// IsSource reports whether a path is source code whose imports are scanned.
	IsSource(p string) bool
	// ParseImports returns the third-party imports in a source file. Built-in
	// and relative imports are already removed; local is the set of module
	// names that exist inside the repo itself.
	ParseImports(p string, data []byte, local map[string]bool) []model.Import
	// Normalize returns the canonical form of a package name for comparisons.
	Normalize(name string) string
}

// Diff compares base and head packages (all lockfiles of one ecosystem merged)
// and returns what the PR added, changed and removed.
//
// A name that gains a version it did not have at base is "added" if the name
// was absent at base, otherwise "upgraded" (Old = the closest base version).
func Diff(base, head []model.Package) []model.Change {
	baseByName := map[string][]model.Package{}
	baseIDs := map[string]bool{}
	for _, p := range base {
		baseByName[p.Key()] = append(baseByName[p.Key()], p)
		baseIDs[p.ID()] = true
	}
	headNames := map[string]bool{}
	seen := map[string]bool{}
	var out []model.Change
	for _, p := range head {
		headNames[p.Key()] = true
		if baseIDs[p.ID()] || seen[p.ID()] {
			continue
		}
		seen[p.ID()] = true
		np := p
		if olds, ok := baseByName[p.Key()]; ok {
			old := closest(olds, p)
			out = append(out, model.Change{Kind: model.Upgraded, Old: &old, New: &np})
		} else {
			out = append(out, model.Change{Kind: model.Added, New: &np})
		}
	}
	removed := map[string]bool{}
	for _, p := range base {
		if !headNames[p.Key()] && !removed[p.Key()] {
			removed[p.Key()] = true
			op := p
			out = append(out, model.Change{Kind: model.Removed, Old: &op})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Pkg().ID() < out[j].Pkg().ID() })
	return out
}

// closest picks the base version most likely to be the one replaced: the same
// lockfile first, then the highest version string.
func closest(olds []model.Package, p model.Package) model.Package {
	best := olds[0]
	for _, o := range olds[1:] {
		sameLock := o.Lockfile == p.Lockfile
		bestSame := best.Lockfile == p.Lockfile
		if sameLock && !bestSame || sameLock == bestSame && CompareVersions(o.Version, best.Version) > 0 {
			best = o
		}
	}
	return best
}

// CompareVersions compares dotted version strings numerically where possible.
func CompareVersions(a, b string) int {
	as := strings.FieldsFunc(a, func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	bs := strings.FieldsFunc(b, func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y string
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		xn, xok := num(x)
		yn, yok := num(y)
		switch {
		case xok && yok:
			if xn != yn {
				if xn < yn {
					return -1
				}
				return 1
			}
		case x != y:
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func num(s string) (int, bool) {
	if s == "" {
		return 0, true
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// Base returns the file name of a repo-relative path.
func Base(p string) string { return path.Base(p) }

// LineOf returns the 1-based line number of byte offset i in data.
func LineOf(data []byte, i int) int {
	if i > len(data) {
		i = len(data)
	}
	n := 1
	for _, c := range data[:i] {
		if c == '\n' {
			n++
		}
	}
	return n
}
