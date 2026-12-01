// Package config loads .customs.yml.
//
// Customs has no third-party dependencies, so this file reads the small subset
// of YAML the config needs: scalars, inline lists, block lists and a block list
// of maps (for allow entries).
package config

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Allow suppresses findings for a package or rule until a date.
type Allow struct {
	Package string    // "npm:left-pad", "pypi:requests", "left-pad", or "" for any
	Rule    string    // "CUS201", or "" for any rule
	Until   time.Time // zero = never expires (discouraged)
	Reason  string
}

// Config controls every check. Zero values are replaced by Defaults().
type Config struct {
	CooldownHours       int
	NewcomerDays        int
	MinWeeklyDownloads  int
	Strict              bool   // raise pipeline warnings to blocks
	FailOn              string // "block" (default) or "warn"
	AgentMode           bool   // raise severities for AI-authored PRs
	TrustedActionOwners []string
	InternalScopes      []string // npm scopes that must never resolve from the public registry
	InternalPrefixes    []string // package-name prefixes that must never resolve publicly
	AllowedRegistries   []string // hosts lockfiles may resolve from
	IgnorePaths         []string // path prefixes skipped by the import scanner
	Allow               []Allow
}

// Defaults returns the config used when there is no .customs.yml.
func Defaults() Config {
	return Config{
		CooldownHours:       72,
		NewcomerDays:        30,
		MinWeeklyDownloads:  500,
		FailOn:              "block",
		AgentMode:           true,
		TrustedActionOwners: []string{"actions", "github"},
		AllowedRegistries: []string{
			"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com",
			"files.pythonhosted.org", "pypi.org",
		},
		IgnorePaths: []string{"node_modules/", "vendor/", ".venv/", "venv/", "dist/", "build/", ".next/", "testdata/", "__pycache__/"},
	}
}

// Load reads path. A missing file returns Defaults() with no error.
func Load(path string) (Config, error) {
	cfg := Defaults()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	return Parse(f, cfg)
}

type rawLine struct {
	indent int
	text   string
	num    int
}

// Parse reads YAML text from r on top of base.
func Parse(r interface{ Read([]byte) (int, error) }, base Config) (Config, error) {
	cfg := base
	var lines []rawLine
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		raw := strings.TrimRight(stripComment(sc.Text()), " \t")
		if strings.TrimSpace(raw) == "" {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		lines = append(lines, rawLine{indent, strings.TrimSpace(raw), n})
	}
	if err := sc.Err(); err != nil {
		return cfg, err
	}

	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if l.indent != 0 {
			return cfg, fmt.Errorf(".customs.yml line %d: unexpected indentation", l.num)
		}
		key, val, ok := strings.Cut(l.text, ":")
		if !ok {
			return cfg, fmt.Errorf(".customs.yml line %d: expected key: value", l.num)
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)

		// Collect the indented block that belongs to this key.
		var block []rawLine
		for i+1 < len(lines) && lines[i+1].indent > 0 {
			i++
			block = append(block, lines[i])
		}

		var err error
		switch key {
		case "cooldown_hours":
			cfg.CooldownHours, err = atoi(val, l.num)
		case "newcomer_days":
			cfg.NewcomerDays, err = atoi(val, l.num)
		case "min_weekly_downloads":
			cfg.MinWeeklyDownloads, err = atoi(val, l.num)
		case "strict":
			cfg.Strict, err = atob(val, l.num)
		case "agent_mode":
			cfg.AgentMode, err = atob(val, l.num)
		case "fail_on":
			v := strings.ToLower(unquote(val))
			if v != "block" && v != "warn" {
				err = fmt.Errorf(".customs.yml line %d: fail_on must be block or warn", l.num)
			}
			cfg.FailOn = v
		case "trusted_action_owners":
			cfg.TrustedActionOwners, err = list(val, block)
		case "internal_scopes":
			cfg.InternalScopes, err = list(val, block)
		case "internal_prefixes":
			cfg.InternalPrefixes, err = list(val, block)
		case "allowed_registries":
			cfg.AllowedRegistries, err = list(val, block)
		case "ignore_paths":
			cfg.IgnorePaths, err = list(val, block)
		case "allow":
			cfg.Allow, err = allowList(block)
		default:
			err = fmt.Errorf(".customs.yml line %d: unknown key %q", l.num, key)
		}
		if err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

func stripComment(s string) string {
	inS, inD := false, false
	for i, c := range s {
		switch c {
		case '\'':
			if !inD {
				inS = !inS
			}
		case '"':
			if !inS {
				inD = !inD
			}
		case '#':
			if !inS && !inD && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				return s[:i]
			}
		}
	}
	return s
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '\'' && s[len(s)-1] == '\'') {
		return s[1 : len(s)-1]
	}
	return s
}

func atoi(s string, line int) (int, error) {
	v, err := strconv.Atoi(unquote(s))
	if err != nil || v < 0 {
		return 0, fmt.Errorf(".customs.yml line %d: expected a whole number, got %q", line, s)
	}
	return v, nil
}

func atob(s string, line int) (bool, error) {
	switch strings.ToLower(unquote(s)) {
	case "true", "yes", "on":
		return true, nil
	case "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf(".customs.yml line %d: expected true or false, got %q", line, s)
}

func list(inline string, block []rawLine) ([]string, error) {
	var out []string
	if inline != "" {
		if !strings.HasPrefix(inline, "[") || !strings.HasSuffix(inline, "]") {
			return nil, fmt.Errorf("expected a list, got %q", inline)
		}
		for _, p := range strings.Split(inline[1:len(inline)-1], ",") {
			if p = unquote(p); p != "" {
				out = append(out, p)
			}
		}
		return out, nil
	}
	for _, b := range block {
		if !strings.HasPrefix(b.text, "- ") && b.text != "-" {
			return nil, fmt.Errorf(".customs.yml line %d: expected a list item", b.num)
		}
		if v := unquote(strings.TrimPrefix(b.text, "-")); v != "" {
			out = append(out, v)
		}
	}
	return out, nil
}

func allowList(block []rawLine) ([]Allow, error) {
	var out []Allow
	var cur *Allow
	for _, b := range block {
		text := b.text
		if strings.HasPrefix(text, "- ") || text == "-" {
			out = append(out, Allow{})
			cur = &out[len(out)-1]
			text = strings.TrimSpace(strings.TrimPrefix(text, "-"))
			if text == "" {
				continue
			}
		}
		if cur == nil {
			return nil, fmt.Errorf(".customs.yml line %d: allow entries must start with '-'", b.num)
		}
		k, v, ok := strings.Cut(text, ":")
		if !ok {
			return nil, fmt.Errorf(".customs.yml line %d: expected key: value", b.num)
		}
		v = unquote(v)
		switch strings.TrimSpace(k) {
		case "package":
			cur.Package = v
		case "rule":
			cur.Rule = strings.ToUpper(v)
		case "reason":
			cur.Reason = v
		case "until":
			t, err := time.Parse("2006-01-02", v)
			if err != nil {
				return nil, fmt.Errorf(".customs.yml line %d: until must be YYYY-MM-DD", b.num)
			}
			cur.Until = t.Add(24*time.Hour - time.Second) // inclusive of that day
		default:
			return nil, fmt.Errorf(".customs.yml line %d: unknown allow field %q", b.num, k)
		}
	}
	for i, a := range out {
		if a.Package == "" && a.Rule == "" {
			return nil, fmt.Errorf(".customs.yml: allow entry %d needs a package or a rule", i+1)
		}
	}
	return out, nil
}

// Matches reports whether an allow entry covers a finding's rule and package.
// pkg is "ecosystem:name@version" or "ecosystem:name" or an action ref.
func (a Allow) Matches(rule, pkg string, now time.Time) bool {
	if !a.Until.IsZero() && now.After(a.Until) {
		return false
	}
	if a.Rule != "" && a.Rule != rule {
		return false
	}
	if a.Package == "" {
		return true
	}
	name := pkg
	if at := strings.LastIndex(name, "@"); at > 0 && !strings.HasSuffix(name[:at], ":") {
		name = name[:at]
	}
	if a.Package == name || a.Package == pkg {
		return true
	}
	// "left-pad" matches "npm:left-pad"
	if !strings.Contains(a.Package, ":") {
		if _, n, ok := strings.Cut(name, ":"); ok && n == a.Package {
			return true
		}
	}
	return false
}
