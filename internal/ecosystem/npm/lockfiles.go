// Package npm reads the JavaScript / TypeScript ecosystem: package.json,
// package-lock.json, pnpm-lock.yaml, yarn.lock (v1 and Berry), bun.lock, and
// import / require statements in JS, TS, JSX, TSX, Vue and Svelte files.
package npm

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

// Adapter implements ecosystem.Adapter for npm, pnpm, yarn and bun.
type Adapter struct{}

func (Adapter) Name() string { return model.NPM }

func (Adapter) Normalize(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

func (Adapter) IsLockfile(p string) bool {
	switch ecosystem.Base(p) {
	case "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock":
		return true
	}
	return false
}

func (Adapter) IsManifest(p string) bool { return ecosystem.Base(p) == "package.json" }

func (a Adapter) ParseLockfile(p string, data []byte) ([]model.Package, error) {
	var pkgs []model.Package
	var err error
	switch ecosystem.Base(p) {
	case "package-lock.json", "npm-shrinkwrap.json":
		pkgs, err = parsePackageLock(data)
	case "pnpm-lock.yaml":
		pkgs, err = parsePnpmLock(data)
	case "yarn.lock":
		pkgs, err = parseYarnLock(data)
	case "bun.lock":
		pkgs, err = parseBunLock(data)
	default:
		return nil, fmt.Errorf("not an npm lockfile: %s", p)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	for i := range pkgs {
		pkgs[i].Ecosystem = model.NPM
		pkgs[i].Lockfile = p
	}
	return pkgs, nil
}

// ---- package.json ----

type packageJSON struct {
	Name                 string            `json:"name"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

func (a Adapter) ParseManifest(p string, data []byte) ([]string, []string, error) {
	var pj packageJSON
	if err := json.Unmarshal(data, &pj); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", p, err)
	}
	var names []string
	for _, m := range []map[string]string{pj.Dependencies, pj.DevDependencies, pj.OptionalDependencies, pj.PeerDependencies} {
		for name, spec := range m {
			names = append(names, a.Normalize(name))
			// "alias": "npm:real-name@^1" declares real-name too.
			if real, ok := strings.CutPrefix(spec, "npm:"); ok {
				if at := strings.LastIndex(real, "@"); at > 0 {
					real = real[:at]
				}
				names = append(names, a.Normalize(real))
			}
		}
	}
	var own []string
	if pj.Name != "" {
		own = append(own, a.Normalize(pj.Name))
	}
	return names, own, nil
}

// ---- package-lock.json (v1, v2, v3) ----

type lockEntry struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Resolved  string `json:"resolved"`
	Integrity string `json:"integrity"`
	Link      bool   `json:"link"`
}

type lockEntryV1 struct {
	lockEntry
	Dependencies map[string]lockEntryV1 `json:"dependencies"` // v1 nesting
}

type packageLock struct {
	Packages     map[string]lockEntry `json:"packages"`
	Dependencies json.RawMessage      `json:"dependencies"`
}

func parsePackageLock(data []byte) ([]model.Package, error) {
	var pl packageLock
	if err := json.Unmarshal(data, &pl); err != nil {
		return nil, err
	}
	var out []model.Package
	if len(pl.Packages) > 0 {
		for key, e := range pl.Packages {
			if key == "" || e.Link || e.Version == "" {
				continue
			}
			i := strings.LastIndex(key, "node_modules/")
			if i < 0 {
				continue // workspace folder, not a registry package
			}
			name := key[i+len("node_modules/"):]
			if e.Name != "" {
				name = e.Name
			}
			out = append(out, model.Package{Name: name, Version: e.Version, Resolved: e.Resolved, Integrity: e.Integrity})
		}
		return out, nil
	}
	var deps map[string]lockEntryV1
	if len(pl.Dependencies) > 0 {
		if err := json.Unmarshal(pl.Dependencies, &deps); err != nil {
			return nil, err
		}
	}
	var walk func(map[string]lockEntryV1)
	walk = func(m map[string]lockEntryV1) {
		for name, e := range m {
			if e.Version != "" && !strings.HasPrefix(e.Version, "file:") {
				out = append(out, model.Package{Name: name, Version: e.Version, Resolved: e.Resolved, Integrity: e.Integrity})
			}
			walk(e.Dependencies)
		}
	}
	walk(deps)
	return out, nil
}

// ---- pnpm-lock.yaml (v5, v6, v9) ----

var pnpmIntegrity = regexp.MustCompile(`integrity:\s*['"]?([A-Za-z0-9+/=._-]+-[A-Za-z0-9+/=]+)`)
var pnpmTarball = regexp.MustCompile(`tarball:\s*['"]?([^,'"}\s]+)`)

// name (optionally scoped) @ version, stopping at a peer suffix "(...)" or v5 "_peer".
// v5 keys: "name/1.2.3" or "@scope/name/1.2.3", optionally with a "_peer@x" suffix.
var pnpmV5 = regexp.MustCompile(`^(@[^/@]+/[^/@]+|[^/@]+)/([0-9][^_(/@]*)(?:[_(].*)?$`)

var pnpmNameVer = regexp.MustCompile(`^(@[^/@]+/[^@]+|[^@]+)@([^(_]+)`)

func parsePnpmLock(data []byte) ([]model.Package, error) {
	var out []model.Package
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	inPackages := false
	cur := -1
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 {
			inPackages = trimmed == "packages:"
			cur = -1
			continue
		}
		if !inPackages {
			continue
		}
		if indent == 2 && strings.HasSuffix(trimmed, ":") {
			name, version, ok := splitPnpmKey(strings.TrimSuffix(trimmed, ":"))
			if !ok {
				cur = -1
				continue
			}
			out = append(out, model.Package{Name: name, Version: version})
			cur = len(out) - 1
			continue
		}
		if cur >= 0 && indent >= 4 {
			if m := pnpmIntegrity.FindStringSubmatch(trimmed); m != nil {
				out[cur].Integrity = m[1]
			}
			if m := pnpmTarball.FindStringSubmatch(trimmed); m != nil {
				out[cur].Resolved = m[1]
			}
		}
	}
	return out, sc.Err()
}

// splitPnpmKey handles "/name@1.2.3", "name@1.2.3(peer@1)", "/@scope/name/1.2.3" (v5).
func splitPnpmKey(k string) (string, string, bool) {
	k = strings.Trim(k, `'"`)
	k = strings.TrimPrefix(k, "/")
	if m := pnpmV5.FindStringSubmatch(k); m != nil {
		return m[1], m[2], true
	}
	if m := pnpmNameVer.FindStringSubmatch(k); m != nil {
		name, ver := m[1], m[2]
		if strings.Contains(ver, ":") || strings.Contains(ver, "/") {
			return "", "", false // link:, file:, git URLs
		}
		return name, ver, ver != ""
	}
	if sl := strings.LastIndex(k, "/"); sl > 0 { // v5 "name/1.2.3"
		name, ver := k[:sl], k[sl+1:]
		if ver != "" && ver[0] >= '0' && ver[0] <= '9' {
			return name, ver, true
		}
	}
	return "", "", false
}

// ---- yarn.lock (v1 and Berry) ----

func parseYarnLock(data []byte) ([]model.Package, error) {
	var out []model.Package
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	cur := -1
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(line, ":") {
			spec := strings.TrimSuffix(line, ":")
			first := strings.Trim(strings.TrimSpace(strings.Split(spec, ",")[0]), `"`)
			if first == "__metadata" {
				cur = -1
				continue
			}
			name := first
			if at := strings.LastIndex(first, "@"); at > 0 {
				name = first[:at]
			}
			if strings.Contains(first, "@workspace:") || strings.Contains(first, "@link:") || strings.Contains(first, "@portal:") || strings.Contains(first, "@file:") {
				cur = -1
				continue
			}
			out = append(out, model.Package{Name: name})
			cur = len(out) - 1
			continue
		}
		if cur < 0 {
			continue
		}
		t := strings.TrimSpace(line)
		key, val := yarnField(t)
		switch key {
		case "version":
			out[cur].Version = val
		case "resolved":
			out[cur].Resolved = val
		case "integrity":
			out[cur].Integrity = val
		case "resolution":
			// "lodash@npm:4.17.21" - also catches aliases to another name
			if i := strings.Index(val, "@npm:"); i > 0 {
				out[cur].Name = val[:i]
			}
		case "checksum":
			out[cur].Integrity = "berry-" + val
		}
	}
	// Drop entries without a version (should not happen) and local workspace placeholders.
	filtered := out[:0]
	for _, p := range out {
		if p.Version != "" && p.Version != "0.0.0-use.local" {
			filtered = append(filtered, p)
		}
	}
	return filtered, sc.Err()
}

func yarnField(t string) (string, string) {
	k, v, ok := strings.Cut(t, ": ")
	if !ok {
		k, v, ok = strings.Cut(t, " ")
		if !ok {
			return "", ""
		}
	}
	return strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"`)
}

// ---- bun.lock (text JSONC format, Bun 1.2+) ----

var trailingComma = regexp.MustCompile(`,(\s*[}\]])`)

func parseBunLock(data []byte) ([]model.Package, error) {
	clean := trailingComma.ReplaceAll(stripJSONComments(data), []byte("$1"))
	var doc struct {
		Packages map[string][]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(clean, &doc); err != nil {
		return nil, err
	}
	var out []model.Package
	for _, v := range doc.Packages {
		if len(v) == 0 {
			continue
		}
		var id string
		if json.Unmarshal(v[0], &id) != nil {
			continue
		}
		at := strings.LastIndex(id, "@")
		if at <= 0 {
			continue
		}
		name, ver := id[:at], id[at+1:]
		if strings.Contains(ver, ":") {
			continue // workspace:, link:, git refs
		}
		p := model.Package{Name: name, Version: ver}
		if len(v) >= 4 {
			var integ string
			if json.Unmarshal(v[3], &integ) == nil {
				p.Integrity = integ
			}
		}
		if len(v) >= 2 {
			var res string
			if json.Unmarshal(v[1], &res) == nil && strings.HasPrefix(res, "http") {
				p.Resolved = res
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// stripJSONComments removes // and /* */ comments outside strings.
func stripJSONComments(b []byte) []byte {
	var out bytes.Buffer
	inStr, esc := false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			out.WriteByte(c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(b) && b[i+1] == '/' {
			for i < len(b) && b[i] != '\n' {
				i++
			}
			out.WriteByte('\n')
			continue
		}
		if c == '/' && i+1 < len(b) && b[i+1] == '*' {
			i += 2
			for i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		out.WriteByte(c)
	}
	return out.Bytes()
}
