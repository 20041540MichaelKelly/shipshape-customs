// Package model holds the types shared by every part of Customs.
package model

import (
	"fmt"
	"sort"
	"strings"
)

// Severity of a finding. Only Block fails the build.
type Severity int

const (
	Info Severity = iota
	Warn
	Block
)

func (s Severity) String() string {
	switch s {
	case Block:
		return "block"
	case Warn:
		return "warn"
	default:
		return "info"
	}
}

// Lower is one step less severe.
func (s Severity) Lower() Severity { return max(s-1, Info) }

// ParseSeverity turns "block", "warn" or "info" into a Severity.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "block":
		return Block, nil
	case "warn", "warning":
		return Warn, nil
	case "info":
		return Info, nil
	}
	return Info, fmt.Errorf("unknown severity %q", s)
}

// Raise moves a severity up one level, capped at Block.
func (s Severity) Raise() Severity {
	if s >= Block {
		return Block
	}
	return s + 1
}

// Ecosystem names used in package identities and reports.
const (
	NPM    = "npm"
	PyPI   = "pypi"
	GitHub = "github-actions"
)

// Package is one resolved dependency taken from a lockfile.
type Package struct {
	Ecosystem string
	Name      string
	Version   string
	Resolved  string // tarball / download URL when the lockfile records it
	Integrity string // integrity hash when the lockfile records it
	Lockfile  string // repo-relative path of the lockfile it came from
	Direct    bool   // declared directly in a manifest
}

// Key identifies a package independent of version.
func (p Package) Key() string { return p.Ecosystem + ":" + p.Name }

// ID identifies one exact version.
func (p Package) ID() string { return p.Ecosystem + ":" + p.Name + "@" + p.Version }

// ChangeKind says what a PR did to a package.
type ChangeKind string

const (
	Added    ChangeKind = "added"
	Upgraded ChangeKind = "upgraded" // any version change, up or down
	Removed  ChangeKind = "removed"
)

// Change is a package difference between the base and head of a PR.
type Change struct {
	Kind ChangeKind
	Old  *Package // nil when added
	New  *Package // nil when removed
}

// Pkg returns the head-side package when there is one, else the base side.
func (c Change) Pkg() Package {
	if c.New != nil {
		return *c.New
	}
	return *c.Old
}

// Import is one import statement found in source code.
type Import struct {
	Ecosystem string
	Module    string // the import specifier as written, e.g. "lodash/fp" or "yaml"
	Package   string // the registry package it maps to, e.g. "lodash" or "PyYAML"
	File      string
	Line      int
	Computed  bool // require(variable), import(expr), importlib.import_module(var)
	URL       bool // import from https://...
	TypeOnly  bool // read by type checkers and never run, e.g. under "if TYPE_CHECKING:"
	Listed    bool // the script itself lists the package, in a "# /// script" block (PEP 723)
	Old       bool // the same file had it before this change
}

// Finding is one result reported to the user.
type Finding struct {
	Rule     string // stable id, e.g. "CUS101"
	Layer    string // which defence layer produced it
	Severity Severity
	Package  string // ecosystem:name@version or action ref, when relevant
	File     string
	Line     int
	Title    string // one line
	Detail   string // why it fired
	Fix      string // what to do
	Allowed  bool   // matched an allow-list entry; reported but never blocks
}

// SortFindings orders findings most severe first, then by rule, file and package.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Allowed != b.Allowed {
			return !a.Allowed
		}
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.Line < b.Line
	})
}

// Counts returns how many findings there are at each severity, ignoring allowed ones.
func Counts(fs []Finding) (block, warn, info int) {
	for _, f := range fs {
		if f.Allowed {
			continue
		}
		switch f.Severity {
		case Block:
			block++
		case Warn:
			warn++
		default:
			info++
		}
	}
	return
}
