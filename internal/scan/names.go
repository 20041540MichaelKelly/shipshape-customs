// SPDX-License-Identifier: MIT

package scan

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

var (
	paths    = regexp.MustCompile(`^(tsconfig|jsconfig)([.-][\w.-]+)?\.json$`)
	deno     = regexp.MustCompile(`^(deno\.jsonc?|jsr\.jsonc?|import_map\.json)$`)
	bundler  = regexp.MustCompile(`^(vite|vitest|webpack|rollup|nuxt|astro|svelte|electron\.vite)\.config\.[cm]?[jt]s$`)
	aliases  = regexp.MustCompile(`(?s)\balias\s*:\s*[\[{](.*?)\n?\s*[\]}]\s*[,}\n]`)
	aliasKey = regexp.MustCompile(`(?:^|[\s{,])find\s*:\s*['"]([@\w./-]+)['"]|(?:^|[\s{,])(?:['"]([@\w./-]+)['"]|([\w$]+))\s*:`)
	trailing = regexp.MustCompile(`,(\s*[}\]])`)
)

// shortNames lists the names a project gives to its own files and to packages
// that do not come from npm: tsconfig's paths, a bundler's aliases, and Deno's
// imports. "@ui/*" stands for everything under it, so it is listed as "@ui/". Nothing is
// skipped because of this that is really from npm: a package has to be
// declared or locked to be installed, and those are looked up in any case.
func shortNames(files []string, read func(string) ([]byte, error)) map[string]bool {
	out := map[string]bool{}
	for _, f := range files {
		name := path.Base(f)
		if !paths.MatchString(name) && !deno.MatchString(name) && !bundler.MatchString(name) {
			continue
		}
		b, err := read(f)
		if err != nil || b == nil {
			continue
		}
		if bundler.MatchString(name) {
			for _, in := range aliases.FindAllSubmatch(uncomment(b), -1) {
				for _, m := range aliasKey.FindAllSubmatch(in[1], -1) {
					if k := strings.TrimSuffix(string(m[1])+string(m[2])+string(m[3]), "/"); k != "" && k != "find" && k != "replacement" && k != "customResolver" {
						out[strings.ToLower(k)], out[strings.ToLower(k)+"/"] = true, true
					}
				}
			}
			continue
		}
		var c struct {
			Name            string
			Imports         map[string]any
			CompilerOptions struct{ Paths map[string]any }
		}
		if json.Unmarshal(trailing.ReplaceAll(uncomment(b), []byte("$1")), &c) != nil {
			continue
		}
		if paths.MatchString(name) {
			for k := range c.CompilerOptions.Paths {
				if n := strings.TrimSuffix(k, "*"); n != "" { // "*" on its own is a list of places to look, not a name
					out[strings.ToLower(n)] = true
				}
			}
			continue
		}
		if c.Name != "" {
			out[strings.ToLower(c.Name)] = true
		}
		for k, v := range c.Imports {
			if to, ok := v.(string); ok && !strings.HasPrefix(to, "npm:") {
				out[strings.ToLower(k)] = true
			}
		}
	}
	return out
}

// uncomment takes the comments out of a settings file, and leaves the // in an
// address alone.
func uncomment(b []byte) []byte {
	out := append([]byte(nil), b...)
	for i, in := 0, false; i < len(out); i++ {
		switch {
		case in:
			if out[i] == '\\' {
				i++
			} else if out[i] == '"' {
				in = false
			}
		case out[i] == '"':
			in = true
		case out[i] == '/' && i+1 < len(out) && out[i+1] == '/':
			for ; i < len(out) && out[i] != '\n'; i++ {
				out[i] = ' '
			}
		case out[i] == '/' && i+1 < len(out) && out[i+1] == '*':
			for ; i < len(out) && !(out[i] == '*' && i+1 < len(out) && out[i+1] == '/'); i++ {
				if out[i] != '\n' {
					out[i] = ' '
				}
			}
			for n := 0; n < 2 && i < len(out); n++ {
				out[i] = ' '
				i++
			}
			i--
		}
	}
	return out
}
