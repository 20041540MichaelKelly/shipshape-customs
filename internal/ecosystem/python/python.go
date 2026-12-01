// Package python reads the Python ecosystem: requirements*.txt, pyproject.toml,
// poetry.lock, uv.lock, Pipfile / Pipfile.lock, and import statements in .py
// files and Jupyter notebooks.
package python

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/ecosystem"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
)

// Adapter implements ecosystem.Adapter for PyPI.
type Adapter struct{}

func (Adapter) Name() string { return model.PyPI }

var sepRun = regexp.MustCompile(`[-_.]+`)

// Normalize applies PEP 503 name normalisation.
func (Adapter) Normalize(name string) string {
	return sepRun.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

func isRequirements(p string) bool {
	b := ecosystem.Base(p)
	return strings.HasSuffix(b, ".txt") && (strings.HasPrefix(b, "requirements") || strings.Contains(p, "requirements/"))
}

// requirements files are both lockfiles (when pinned) and manifests.
func (Adapter) IsLockfile(p string) bool {
	switch ecosystem.Base(p) {
	case "poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock":
		return true
	}
	return isRequirements(p)
}

func (Adapter) IsManifest(p string) bool {
	switch ecosystem.Base(p) {
	case "pyproject.toml", "Pipfile", "setup.cfg":
		return true
	}
	return isRequirements(p)
}

func (a Adapter) ParseLockfile(p string, data []byte) ([]model.Package, error) {
	var pkgs []model.Package
	var err error
	switch b := ecosystem.Base(p); {
	case b == "poetry.lock" || b == "uv.lock" || b == "pdm.lock":
		pkgs = parseTOMLPackages(data)
	case b == "Pipfile.lock":
		pkgs, err = parsePipfileLock(data)
	case isRequirements(p):
		pkgs, _ = parseRequirements(data)
	default:
		return nil, fmt.Errorf("not a Python lockfile: %s", p)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	for i := range pkgs {
		pkgs[i].Ecosystem = model.PyPI
		pkgs[i].Name = a.Normalize(pkgs[i].Name)
		pkgs[i].Lockfile = p
	}
	return pkgs, nil
}

// ---- requirements.txt ----

var reqLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$`)
var reqHash = regexp.MustCompile(`--hash[= ]([a-z0-9]+:[a-f0-9]+)`)

// parseRequirements returns pinned packages (name==version) and every declared name.
func parseRequirements(data []byte) ([]model.Package, []string) {
	var pkgs []model.Package
	var names []string
	// Join backslash continuations first.
	text := strings.ReplaceAll(string(data), "\\\r\n", " ")
	text = strings.ReplaceAll(text, "\\\n", " ")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		hash := ""
		if m := reqHash.FindStringSubmatch(line); m != nil {
			hash = m[1]
		}
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue // comments, -r, -e, --index-url
		}
		if strings.Contains(line, "://") || strings.HasPrefix(line, ".") || strings.HasPrefix(line, "/") {
			continue // direct URLs and local paths
		}
		if i := strings.Index(line, ";"); i >= 0 {
			line = line[:i] // environment markers
		}
		m := reqLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[1]
		names = append(names, name)
		spec := strings.TrimSpace(m[3])
		if i := strings.Index(spec, " --"); i >= 0 {
			spec = spec[:i]
		}
		if v, ok := strings.CutPrefix(spec, "=="); ok && !strings.ContainsAny(v, ",*<>!") {
			pkgs = append(pkgs, model.Package{Name: name, Version: strings.TrimSpace(v), Integrity: hash})
		} else if v, ok := strings.CutPrefix(spec, "==="); ok {
			pkgs = append(pkgs, model.Package{Name: name, Version: strings.TrimSpace(v), Integrity: hash})
		}
	}
	return pkgs, names
}

// ---- poetry.lock / uv.lock / pdm.lock: [[package]] tables ----

var tomlKV = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s*=\s*(.+)$`)
var tomlURL = regexp.MustCompile(`url\s*=\s*"([^"]+)"`)
var tomlHash = regexp.MustCompile(`hash\s*=\s*"([a-z0-9]+:[a-f0-9]+)"`)
var tomlRegistry = regexp.MustCompile(`registry\s*=\s*"([^"]+)"`)

func parseTOMLPackages(data []byte) []model.Package {
	var out []model.Package
	cur := -1
	inPkgTable := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			if line == "[[package]]" {
				out = append(out, model.Package{})
				cur = len(out) - 1
				inPkgTable = true
			} else {
				inPkgTable = false // sub-tables like [package.dependencies]
			}
			continue
		}
		if cur < 0 {
			continue
		}
		if inPkgTable {
			if m := tomlKV.FindStringSubmatch(line); m != nil {
				switch m[1] {
				case "name":
					out[cur].Name = strings.Trim(m[2], `"' `)
				case "version":
					out[cur].Version = strings.Trim(m[2], `"' `)
				case "source":
					if r := tomlRegistry.FindStringSubmatch(m[2]); r != nil {
						out[cur].Resolved = r[1]
					}
					if strings.Contains(m[2], "editable") || strings.Contains(m[2], "virtual") || strings.Contains(m[2], "directory") || strings.Contains(m[2], "path") {
						out[cur].Version = "" // local project, not from a registry
						cur = -1
						continue
					}
				}
			}
		}
		if cur >= 0 && out[cur].Integrity == "" {
			if m := tomlHash.FindStringSubmatch(line); m != nil {
				out[cur].Integrity = m[1]
			}
		}
		if cur >= 0 && out[cur].Resolved == "" {
			if m := tomlURL.FindStringSubmatch(line); m != nil && strings.HasPrefix(m[1], "http") {
				out[cur].Resolved = m[1]
			}
		}
	}
	filtered := out[:0]
	for _, p := range out {
		if p.Name != "" && p.Version != "" {
			filtered = append(filtered, p)
		}
	}
	return filtered
}

// ---- Pipfile.lock ----

func parsePipfileLock(data []byte) ([]model.Package, error) {
	var doc map[string]map[string]struct {
		Version string   `json:"version"`
		Hashes  []string `json:"hashes"`
		Index   string   `json:"index"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []model.Package
	for _, section := range []string{"default", "develop"} {
		for name, e := range doc[section] {
			v := strings.TrimPrefix(e.Version, "==")
			if v == "" {
				continue
			}
			p := model.Package{Name: name, Version: v}
			if len(e.Hashes) > 0 {
				p.Integrity = e.Hashes[0]
			}
			out = append(out, p)
		}
	}
	return out, nil
}

// ---- manifests: pyproject.toml, Pipfile, setup.cfg, requirements ----

var depString = regexp.MustCompile(`"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?[^"]*"|'([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?[^']*'`)
var projectName = regexp.MustCompile(`(?m)^\s*name\s*=\s*["']([^"']+)["']`)

func (a Adapter) ParseManifest(p string, data []byte) ([]string, []string, error) {
	var names, own []string
	switch b := ecosystem.Base(p); {
	case isRequirements(p):
		_, names = parseRequirements(data)
	case b == "pyproject.toml":
		names, own = parsePyproject(data)
	case b == "Pipfile":
		names = tableKeys(data, func(h string) bool { return h == "packages" || h == "dev-packages" })
	case b == "setup.cfg":
		names = setupCfg(data)
	}
	for i := range names {
		names[i] = a.Normalize(names[i])
	}
	for i := range own {
		own[i] = a.Normalize(own[i])
	}
	return names, own, nil
}

// parsePyproject reads PEP 621 dependency arrays, optional-dependencies,
// dependency-groups, and Poetry dependency tables.
func parsePyproject(data []byte) (names, own []string) {
	section := ""
	inArray := false
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && !inArray {
			section = strings.Trim(line, "[] ")
			continue
		}
		isArraySection := section == "project" || section == "project.optional-dependencies" || section == "dependency-groups" ||
			section == "build-system" || section == "tool.uv"
		if inArray {
			for _, m := range depString.FindAllStringSubmatch(line, -1) {
				names = append(names, first(m[1], m[2]))
			}
			if strings.Contains(unquoted(line), "]") {
				inArray = false
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if section == "project" && key == "name" {
			own = append(own, strings.Trim(val, `"' `))
			continue
		}
		if section == "tool.poetry" && key == "name" {
			own = append(own, strings.Trim(val, `"' `))
			continue
		}
		if isArraySection && strings.HasPrefix(val, "[") &&
			(section != "project" || key == "dependencies") &&
			(section != "build-system" || key == "requires") &&
			(section != "tool.uv" || key == "dev-dependencies") {
			for _, m := range depString.FindAllStringSubmatch(val, -1) {
				names = append(names, first(m[1], m[2]))
			}
			if !strings.Contains(unquoted(val), "]") {
				inArray = true
			}
			continue
		}
		if strings.HasPrefix(section, "tool.poetry") && strings.HasSuffix(section, "dependencies") && key != "python" {
			names = append(names, strings.Trim(key, `"' `))
		}
	}
	return names, own
}

func tableKeys(data []byte, want func(string) bool) []string {
	var names []string
	section := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") {
			section = strings.Trim(line, "[] ")
			continue
		}
		if !want(section) {
			continue
		}
		if k, _, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			names = append(names, strings.Trim(strings.TrimSpace(k), `"'`))
		}
	}
	return names
}

func setupCfg(data []byte) []string {
	var names []string
	in := false
	for _, raw := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(raw), "install_requires") {
			in = true
			continue
		}
		if in {
			if raw == "" || (raw[0] != ' ' && raw[0] != '\t') {
				in = false
				continue
			}
			if m := reqLine.FindStringSubmatch(strings.TrimSpace(raw)); m != nil {
				names = append(names, m[1])
			}
		}
	}
	return names
}

var quoted = regexp.MustCompile(`"[^"]*"|'[^']*'`)

// unquoted removes quoted strings so brackets inside them (extras) are ignored.
func unquoted(s string) string { return quoted.ReplaceAllString(s, "") }

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
