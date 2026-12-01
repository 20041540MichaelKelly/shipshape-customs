// Command customs checks a pull request's imports, dependencies and CI workflows
// for supply-chain attacks.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/checks"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/config"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/fix"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/gitsrc"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/registry"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/report"
	"github.com/20041540MichaelKelly/shipshape-customs/internal/scan"
)

// version is set at build time with -ldflags "-X main.version=v0.1.0".
var version = "v0.1.0"

const usage = `Shipshape Customs: supply-chain checks for every import, in any language.

Usage:
  customs scan  [flags]   check the current change (exit 1 if it should be blocked)
  customs fix   [flags]   add release-cooldown settings to npm/pnpm/yarn configs
  customs rules           list every rule (--markdown for docs)
  customs version

Run "customs scan -h" for scan flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var code int
	switch os.Args[1] {
	case "scan":
		code = cmdScan(os.Args[2:])
	case "fix":
		code = cmdFix(os.Args[2:])
	case "rules":
		code = cmdRules(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("shipshape-customs", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		code = 2
	}
	os.Exit(code)
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	dir := fs.String("dir", ".", "repository root")
	base := fs.String("base", "", "base ref to diff against, e.g. origin/main (empty = full scan of direct dependencies)")
	cfgPath := fs.String("config", ".customs.yml", "config file, relative to --dir")
	format := fs.String("format", "text", "stdout format: text, markdown, json, sarif")
	sarifOut := fs.String("sarif", "", "also write SARIF to this file")
	mdOut := fs.String("markdown", "", "also write the Markdown report to this file")
	jsonOut := fs.String("json", "", "also write JSON to this file")
	offline := fs.Bool("offline", false, "skip registry and OSV lookups")
	agent := fs.String("agent", "auto", "AI agent mode: auto, true or false")
	failOn := fs.String("fail-on", "", "override fail_on: block or warn")
	cacheDir := fs.String("cache-dir", defaultCache(), "registry response cache ('' to disable)")
	noColor := fs.Bool("no-color", os.Getenv("NO_COLOR") != "", "disable colour in text output")
	timeout := fs.Duration("timeout", 5*time.Minute, "overall time limit")
	ghOutput := fs.Bool("github-output", false, "write counts to $GITHUB_OUTPUT")
	fixture := fs.String("registry-fixture", os.Getenv("CUSTOMS_REGISTRY_FIXTURE"), "answer registry lookups from a JSON file instead of the network (demos, tests, air-gapped runs)")
	nowFlag := fs.String("now", os.Getenv("CUSTOMS_NOW"), "pretend the current time is this RFC 3339 timestamp (reproducible demos)")
	_ = fs.Parse(args)

	cfgFile := *cfgPath
	if !filepath.IsAbs(cfgFile) {
		cfgFile = filepath.Join(*dir, cfgFile)
	}
	cfg, err := config.Load(cfgFile)
	if err != nil {
		return fail(err)
	}
	if *failOn != "" {
		cfg.FailOn = strings.ToLower(*failOn)
	}
	failSev, err := model.ParseSeverity(cfg.FailOn)
	if err != nil {
		return fail(err)
	}

	repo, err := gitsrc.Open(*dir, *base)
	if err != nil {
		return fail(err)
	}
	in, sum, err := scan.Build(repo, cfg, *agent)
	if err != nil {
		return fail(err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	ctx, cancelT := context.WithTimeout(ctx, *timeout)
	defer cancelT()

	eng := &checks.Engine{Cfg: cfg}
	switch {
	case *fixture != "":
		f, err := registry.LoadFixture(*fixture)
		if err != nil {
			return fail(err)
		}
		eng.Reg = f
	case !*offline:
		eng.Reg = registry.NewHTTP(*cacheDir, version)
	}
	if *nowFlag != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fail(fmt.Errorf("--now: %w", err))
		}
		eng.Now = func() time.Time { return t }
	}
	findings := eng.Run(ctx, in)
	res := report.Result{Version: version, Findings: findings, Summary: sum, FailOn: failSev}

	switch *format {
	case "text":
		report.Text(os.Stdout, res, !*noColor && isTerminal())
	case "markdown", "md":
		report.Markdown(os.Stdout, res)
	case "json":
		err = report.JSON(os.Stdout, res)
	case "sarif":
		err = report.SARIF(os.Stdout, res)
	default:
		return fail(fmt.Errorf("unknown format %q", *format))
	}
	if err != nil {
		return fail(err)
	}
	for _, out := range []struct {
		path  string
		write func(io.Writer) error
	}{
		{*sarifOut, func(w io.Writer) error { return report.SARIF(w, res) }},
		{*jsonOut, func(w io.Writer) error { return report.JSON(w, res) }},
		{*mdOut, func(w io.Writer) error { report.Markdown(w, res); return nil }},
	} {
		if out.path == "" {
			continue
		}
		var buf bytes.Buffer
		if err := out.write(&buf); err != nil {
			return fail(err)
		}
		if err := os.WriteFile(out.path, buf.Bytes(), 0o644); err != nil {
			return fail(err)
		}
	}
	if *ghOutput {
		writeGitHubOutput(res)
	}
	if res.Failed() {
		return 1
	}
	return 0
}

func writeGitHubOutput(res report.Result) {
	p := os.Getenv("GITHUB_OUTPUT")
	if p == "" {
		return
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	b, w, i := model.Counts(res.Findings)
	fmt.Fprintf(f, "blocks=%d\nwarnings=%d\ninfos=%d\nfailed=%t\n", b, w, i, res.Failed())
}

func cmdFix(args []string) int {
	fs := flag.NewFlagSet("fix", flag.ExitOnError)
	dir := fs.String("dir", ".", "project folder")
	days := fs.Int("days", 3, "minimum release age in days")
	dry := fs.Bool("dry-run", false, "show what would change without writing")
	_ = fs.Parse(args)
	changes, err := fix.Cooldown(*dir, *days, *dry)
	if err != nil {
		return fail(err)
	}
	if len(changes) == 0 {
		fmt.Println("Nothing to change: cooldown settings already present, or no npm/pnpm/yarn project found.")
	}
	for _, c := range changes {
		fmt.Printf("%s: %s\n", c.File, c.Action)
	}
	fmt.Println("Python: pip 26.1+ and uv can also hold back new releases; see the README section on cooldowns.")
	return 0
}

func cmdRules(args []string) int {
	if len(args) > 0 && args[0] == "--markdown" {
		fmt.Println("# Rules\n\nGenerated by `customs rules --markdown`. Severities are defaults; agent mode raises each one level and `strict: true` turns CUS401, CUS403 and CUS405 into blocks.")
		layer := ""
		for _, r := range checks.Rules {
			if r.Layer != layer {
				layer = r.Layer
				fmt.Printf("\n## Layer: %s\n", layer)
			}
			fmt.Printf("\n### %s\n\n**%s** · default `%s`\n\n%s\n\n%s\n", r.ID, r.Name, r.Default, r.Summary, r.HelpText)
		}
		return 0
	}
	for _, r := range checks.Rules {
		fmt.Printf("%s  %-13s %-5s %-28s %s\n", r.ID, r.Layer, r.Default, r.Name, r.Summary)
	}
	return 0
}

func defaultCache() string {
	if d := os.Getenv("RUNNER_TEMP"); d != "" {
		return filepath.Join(d, "customs-cache")
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "shipshape-customs")
	}
	return ""
}

func isTerminal() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func fail(err error) int {
	var pe *os.PathError
	if errors.As(err, &pe) {
		fmt.Fprintln(os.Stderr, "customs:", pe)
	} else {
		fmt.Fprintln(os.Stderr, "customs:", err)
	}
	return 2
}
