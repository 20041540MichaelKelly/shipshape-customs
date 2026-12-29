package npm

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/ecosystem"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
)

var sourceExts = []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro"}

func (Adapter) IsSource(p string) bool {
	if strings.HasSuffix(p, ".d.ts") || strings.HasSuffix(p, ".min.js") {
		return false
	}
	for _, e := range sourceExts {
		if strings.HasSuffix(p, e) {
			return true
		}
	}
	return false
}

var (
	// import x from 'a' | import {x} from "a" | import 'a' | import type X from 'a'
	reImport = regexp.MustCompile(`(?:^|[^\w$.])import(?:\s*|[\s{*][^'"\x60;()]*?\bfrom\s*)(['"])([^'"\n]+)['"]`)
	// export * from 'a' | export { x } from 'a'
	reExport = regexp.MustCompile(`(?:^|[^\w$.])export[\s{*][^'"\x60;()]*?\bfrom\s*(['"])([^'"\n]+)['"]`)
	// require('a') | import('a') | jest.mock('a') with a literal argument
	reCallLit = regexp.MustCompile(`(?:^|[^\w$.])(require|import)\s*\(\s*(['"\x60])([^'"\x60\n$]+)['"\x60]\s*[,)]`)
	// createRequire(import.meta.url) makes a require of its own, called at once or by a name of its own
	reMadeCall = regexp.MustCompile(`\bcreateRequire\s*\([^()]*\)\s*\(\s*['"\x60]([^'"\x60\n$]+)['"\x60]\s*[,)]`)
	reMadeName = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=\s*(?:[\w$]+\.)?createRequire\s*\(`)
	// require(x) | import(`./${x}`) | import(name) - anything that is not a plain literal
	reCallAny = regexp.MustCompile(`(?:^|[^\w$.])(require|import)\s*\(\s*([^)\s][^)]*)\)`)
)

// ParseImports finds third-party imports in JS/TS source.
func (a Adapter) ParseImports(p string, data []byte, local map[string]bool) []model.Import {
	src, quoted := stripJSCommentsKeepStrings(data)
	if !testFile.MatchString(p) {
		quoted = nil // elsewhere, code in a string may be on its way to being run
	}
	var out []model.Import
	seen := map[string]bool{}
	add := func(spec string, at, word int, computed bool) { // word is where the import or require itself is
		if quoted != nil && quoted[word] {
			return
		}
		line := ecosystem.LineOf(src, at)
		key := spec + "|" + itoa(line)
		if seen[key] {
			return
		}
		seen[key] = true
		if computed {
			out = append(out, model.Import{Ecosystem: model.NPM, Module: spec, File: p, Line: line, Computed: true})
			return
		}
		if strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://") {
			out = append(out, model.Import{Ecosystem: model.NPM, Module: spec, File: p, Line: line, URL: true})
			return
		}
		pkg, ok := PackageOf(spec)
		if !ok || local[pkg] || under(strings.ToLower(spec), local) {
			return
		}
		out = append(out, model.Import{Ecosystem: model.NPM, Module: spec, Package: pkg, File: p, Line: line})
	}
	for _, re := range []*regexp.Regexp{reImport, reExport} {
		for _, m := range re.FindAllSubmatchIndex(src, -1) {
			add(string(src[m[4]:m[5]]), m[4], m[0]+bytes.IndexAny(src[m[0]:m[1]], "ie"), false)
		}
	}
	literalAt := map[int]bool{}
	for _, m := range reCallLit.FindAllSubmatchIndex(src, -1) {
		literalAt[m[2]] = true
		add(string(src[m[6]:m[7]]), m[6], m[2], false)
	}
	made := []*regexp.Regexp{reMadeCall}
	for _, m := range reMadeName.FindAllSubmatch(src, -1) {
		if name := string(m[1]); name != "require" {
			made = append(made, regexp.MustCompile(`(?:^|[^\w$.])`+regexp.QuoteMeta(name)+`\s*\(\s*['"\x60]([^'"\x60\n$]+)['"\x60]\s*[,)]`))
		}
	}
	for _, re := range made {
		for _, m := range re.FindAllSubmatchIndex(src, -1) {
			add(string(src[m[2]:m[3]]), m[2], bytes.IndexByte(src[m[0]:m[1]], '(')+m[0], false)
		}
	}
	for _, m := range reCallAny.FindAllSubmatchIndex(src, -1) {
		if literalAt[m[2]] {
			continue
		}
		arg := strings.TrimSpace(string(src[m[4]:m[5]]))
		if arg == "" {
			continue
		}
		add(arg, m[4], m[2], true)
	}
	return out
}

// under says whether a name starts with one of the project's own, such as
// "@ui/" for "@ui/button".
func under(spec string, local map[string]bool) bool {
	for i := 0; i < len(spec); i++ {
		if spec[i] == '/' && local[spec[:i+1]] {
			return true
		}
	}
	return local[spec]
}

// PackageOf maps an import specifier to the npm package that provides it.
// It returns false for relative paths, built-ins and bundler aliases.
func PackageOf(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if s == "" || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "/") {
		return "", false
	}
	if strings.HasPrefix(s, "node:") || strings.HasPrefix(s, "bun:") || strings.HasPrefix(s, "deno:") {
		return "", false
	}
	// Bundler / framework aliases: @/x, ~/x, #x, $lib, virtual:x, astro:content
	if strings.HasPrefix(s, "@/") || strings.HasPrefix(s, "~") || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "$") {
		return "", false
	}
	if i := strings.Index(s, ":"); i > 0 {
		return "", false
	}
	if q := strings.IndexAny(s, "?!"); q >= 0 { // webpack loaders / query strings
		s = s[:q]
	}
	parts := strings.Split(s, "/")
	name := parts[0]
	if strings.HasPrefix(s, "@") {
		if len(parts) < 2 || parts[1] == "" {
			return "", false
		}
		name = parts[0] + "/" + parts[1]
	}
	if builtins[name] {
		return "", false
	}
	if !validName.MatchString(name) {
		return "", false
	}
	return strings.ToLower(name), true
}

var validName = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$`)

// A test often holds a piece of code as text, to hand to whatever it tests.
var testFile = regexp.MustCompile(`(?i)\.(test|spec|cy)\.[cm]?[jt]sx?$|(^|/)(__tests__|tests?|spec|e2e)/`)

// stripJSCommentsKeepStrings blanks out // and /* */ comments while keeping
// string and template contents and every newline, so offsets map to lines.
// The second result marks what is inside a string. It is nil if the quotes do
// not add up.
func stripJSCommentsKeepStrings(b []byte) ([]byte, []bool) {
	out := make([]byte, len(b))
	copy(out, b)
	const (
		code = iota
		single
		double
		tmpl
		line
		block
	)
	state, within := code, make([]bool, len(b)+1)
	var open []int // braces still open in each ${ } of a template, which holds code again
	for i := 0; i < len(out); i++ {
		c := out[i]
		switch state {
		case code:
			switch {
			case c == '\'':
				state = single
			case c == '"':
				state = double
			case c == '`':
				state = tmpl
			case c == '{' && len(open) > 0:
				open[len(open)-1]++
			case c == '}' && len(open) > 0:
				if open[len(open)-1]--; open[len(open)-1] < 0 {
					open, state = open[:len(open)-1], tmpl
				}
			case c == '/' && i+1 < len(out) && out[i+1] == '/':
				state = line
				out[i] = ' '
			case c == '/' && i+1 < len(out) && out[i+1] == '*':
				state = block
				out[i] = ' '
			}
		case single, double, tmpl:
			within[i] = true
			if c == '\\' {
				i++
				continue
			}
			if state == tmpl && c == '$' && i+1 < len(out) && out[i+1] == '{' {
				open, state = append(open, 0), code
				i++
				continue
			}
			if (state == single && c == '\'') || (state == double && c == '"') || (state == tmpl && c == '`') {
				state = code
			}
			if c == '\n' && state != tmpl {
				state = code // unterminated string; resync
			}
		case line:
			if c == '\n' {
				state = code
			} else {
				out[i] = ' '
			}
		case block:
			if c == '*' && i+1 < len(out) && out[i+1] == '/' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = code
			} else if c != '\n' {
				out[i] = ' '
			}
		}
	}
	if state == tmpl || len(open) > 0 {
		return out, nil
	}
	return out, within
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// builtins are Node.js core modules that may be imported without "node:".
var builtins = toSet(`assert assert/strict async_hooks buffer child_process cluster console constants crypto
dgram diagnostics_channel dns dns/promises domain events fs fs/promises http http2 https inspector module net os
path path/posix path/win32 perf_hooks process punycode querystring readline readline/promises repl stream
stream/promises stream/web string_decoder sys timers timers/promises tls trace_events tty url util util/types
v8 vm wasi worker_threads zlib test sqlite sea`)

func toSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}
