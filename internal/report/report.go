// Package report renders findings as text, Markdown (PR comment), JSON and SARIF.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/checks"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/scan"
)

// Marker identifies Customs' PR comment so the action can update it in place.
const Marker = "<!-- shipshape-customs -->"

// Result bundles everything a report needs.
type Result struct {
	Version  string
	Findings []model.Finding
	Summary  scan.Summary
	FailOn   model.Severity
}

// Failed reports whether the build should fail.
func (r Result) Failed() bool {
	for _, f := range r.Findings {
		if !f.Allowed && f.Severity >= r.FailOn {
			return true
		}
	}
	return false
}

func verdict(r Result) string {
	b, w, _ := model.Counts(r.Findings)
	switch {
	case r.Failed():
		return fmt.Sprintf("BLOCKED: %d blocking, %d warning%s", b, w, s(w))
	case w > 0:
		return fmt.Sprintf("PASSED with %d warning%s", w, s(w))
	default:
		return "PASSED: nothing suspicious in this change"
	}
}

func s(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func scope(sum scan.Summary) string {
	base := "full scan (no base ref)"
	if sum.Base != "" {
		base = "diff against " + short(sum.Base)
	}
	return fmt.Sprintf("%s · %d package change%s (%d added, %d upgraded) · %d source file%s scanned",
		base, sum.Changes, s(sum.Changes), sum.Added, sum.Upgraded, sum.SourceFiles, s(sum.SourceFiles))
}

func short(ref string) string {
	if len(ref) == 40 {
		return ref[:10]
	}
	return ref
}

func where(f model.Finding) string {
	loc := f.File
	if loc != "" && f.Line > 0 {
		loc = fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	return loc
}

// Text writes a terminal-friendly report.
func Text(w io.Writer, r Result, color bool) {
	paint := func(code, t string) string {
		if !color {
			return t
		}
		return "\x1b[" + code + "m" + t + "\x1b[0m"
	}
	fmt.Fprintln(w, paint("1", "Shipshape Customs "+r.Version))
	fmt.Fprintln(w, paint("2", scope(r.Summary)))
	if r.Summary.Agent {
		fmt.Fprintln(w, paint("35", "AI agent mode: "+r.Summary.AgentReason+" (every finding raised one level)"))
	}
	fmt.Fprintln(w)
	for _, f := range r.Findings {
		label := strings.ToUpper(f.Severity.String())
		code := map[model.Severity]string{model.Block: "1;31", model.Warn: "1;33", model.Info: "1;36"}[f.Severity]
		if f.Allowed {
			label, code = "ALLOWED", "2"
		}
		fmt.Fprintf(w, "%s %s %s\n", paint(code, fmt.Sprintf("%-7s", label)), paint("2", f.Rule), f.Title)
		if loc := where(f); loc != "" {
			fmt.Fprintf(w, "        at   %s\n", loc)
		}
		if f.Detail != "" {
			fmt.Fprintf(w, "        why  %s\n", f.Detail)
		}
		if f.Fix != "" {
			fmt.Fprintf(w, "        fix  %s\n", paint("32", f.Fix))
		}
		fmt.Fprintln(w)
	}
	for _, warn := range r.Summary.Warnings {
		fmt.Fprintln(w, paint("2", "note: "+warn))
	}
	v := verdict(r)
	if r.Failed() {
		fmt.Fprintln(w, paint("1;31", v))
	} else {
		fmt.Fprintln(w, paint("1;32", v))
	}
}

// Markdown writes the PR comment / job summary.
func Markdown(w io.Writer, r Result) {
	fmt.Fprintln(w, Marker)
	icon := "✅"
	if r.Failed() {
		icon = "⛔"
	} else if _, wn, _ := model.Counts(r.Findings); wn > 0 {
		icon = "⚠️"
	}
	fmt.Fprintf(w, "### %s Shipshape Customs — %s\n\n", icon, verdict(r))
	fmt.Fprintf(w, "<sub>%s</sub>\n\n", scope(r.Summary))
	if r.Summary.Agent {
		fmt.Fprintf(w, "> **AI agent mode:** %s, so every finding is raised one level.\n\n", r.Summary.AgentReason)
	}
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "No new imports, packages or workflow changes need attention.")
	} else {
		fmt.Fprintln(w, "| | Rule | Finding | Where |")
		fmt.Fprintln(w, "|---|---|---|---|")
		for _, f := range r.Findings {
			sev := map[model.Severity]string{model.Block: "**Block**", model.Warn: "Warn", model.Info: "Info"}[f.Severity]
			if f.Allowed {
				sev = "~~" + strings.Trim(sev, "*") + "~~ allowed"
			}
			fmt.Fprintf(w, "| %s | `%s` | %s | %s |\n", sev, f.Rule, md(f.Title), mdCode(where(f)))
		}
		fmt.Fprint(w, "\n<details><summary>Why and how to fix</summary>\n\n")
		for _, f := range r.Findings {
			fmt.Fprintf(w, "**%s · %s**  \n%s  \n**Fix:** %s\n\n", f.Rule, md(f.Title), md(f.Detail), md(f.Fix))
		}
		fmt.Fprintln(w, "</details>")
	}
	fmt.Fprintln(w, "\n<sub>Allow a finding with an expiring entry in `.customs.yml`. [How Customs works](https://github.com/20041540MichaelKelly/shipshape-customs#readme)</sub>")
}

func md(t string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "<", "&lt;", ">", "&gt;").Replace(t)
}

func mdCode(t string) string {
	if t == "" {
		return ""
	}
	return "`" + strings.ReplaceAll(t, "`", "'") + "`"
}

// JSON writes machine-readable output.
func JSON(w io.Writer, r Result) error {
	type jf struct {
		Rule     string `json:"rule"`
		Layer    string `json:"layer"`
		Severity string `json:"severity"`
		Allowed  bool   `json:"allowed,omitempty"`
		Package  string `json:"package,omitempty"`
		File     string `json:"file,omitempty"`
		Line     int    `json:"line,omitempty"`
		Title    string `json:"title"`
		Detail   string `json:"detail,omitempty"`
		Fix      string `json:"fix,omitempty"`
	}
	b, wn, in := model.Counts(r.Findings)
	out := struct {
		Tool     string         `json:"tool"`
		Version  string         `json:"version"`
		Failed   bool           `json:"failed"`
		Counts   map[string]int `json:"counts"`
		Summary  scan.Summary   `json:"summary"`
		Findings []jf           `json:"findings"`
	}{"shipshape-customs", r.Version, r.Failed(), map[string]int{"block": b, "warn": wn, "info": in}, r.Summary, []jf{}}
	for _, f := range r.Findings {
		out.Findings = append(out.Findings, jf{f.Rule, f.Layer, f.Severity.String(), f.Allowed, f.Package, f.File, f.Line, f.Title, f.Detail, f.Fix})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// SARIF writes SARIF 2.1.0 for GitHub code scanning.
func SARIF(w io.Writer, r Result) error {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		ShortDescription msg               `json:"shortDescription"`
		FullDescription  msg               `json:"fullDescription"`
		Help             msg               `json:"help"`
		HelpURI          string            `json:"helpUri"`
		Properties       map[string]any    `json:"properties"`
		DefaultConfig    map[string]string `json:"defaultConfiguration"`
	}
	type region struct {
		StartLine int `json:"startLine"`
	}
	type phys struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region *region `json:"region,omitempty"`
	}
	type loc struct {
		PhysicalLocation phys `json:"physicalLocation"`
	}
	type result struct {
		RuleID              string              `json:"ruleId"`
		Level               string              `json:"level"`
		Message             msg                 `json:"message"`
		Locations           []loc               `json:"locations,omitempty"`
		PartialFingerprints map[string]string   `json:"partialFingerprints"`
		Suppressions        []map[string]string `json:"suppressions,omitempty"`
	}
	level := func(s model.Severity) string {
		switch s {
		case model.Block:
			return "error"
		case model.Warn:
			return "warning"
		}
		return "note"
	}
	var rules []rule
	for _, rr := range checks.Rules {
		rules = append(rules, rule{
			ID: rr.ID, Name: rr.Name,
			ShortDescription: msg{rr.Summary}, FullDescription: msg{rr.HelpText}, Help: msg{rr.HelpText},
			HelpURI:       "https://github.com/20041540MichaelKelly/shipshape-customs/blob/main/docs/rules.md#" + strings.ToLower(rr.ID),
			Properties:    map[string]any{"tags": []string{"security", "supply-chain", rr.Layer}},
			DefaultConfig: map[string]string{"level": level(rr.Default)},
		})
	}
	var results []result
	for _, f := range r.Findings {
		if f.File == "" {
			continue // code scanning needs a file location; these appear in the PR comment
		}
		res := result{
			RuleID:  f.Rule,
			Level:   level(f.Severity),
			Message: msg{strings.TrimSpace(f.Title + ". " + f.Detail + " Fix: " + f.Fix)},
			PartialFingerprints: map[string]string{
				"customs/v1": f.Rule + "|" + f.Package + "|" + f.File + "|" + f.Title,
			},
		}
		if f.File != "" {
			var p phys
			p.ArtifactLocation.URI = f.File
			if f.Line > 0 {
				p.Region = &region{StartLine: f.Line}
			}
			res.Locations = []loc{{p}}
		}
		if f.Allowed {
			res.Suppressions = []map[string]string{{"kind": "external", "justification": "allowed in .customs.yml"}}
		}
		results = append(results, res)
	}
	if results == nil {
		results = []result{}
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "Shipshape Customs",
				"informationUri": "https://github.com/20041540MichaelKelly/shipshape-customs",
				"version":        r.Version,
				"rules":          rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
