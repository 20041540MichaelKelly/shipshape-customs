package config

import (
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	src := `# Customs settings
cooldown_hours: 48
newcomer_days: 14
min_weekly_downloads: 1000
strict: true
fail_on: warn
agent_mode: false
trusted_action_owners: [actions, github, "my-org"]
internal_scopes:
  - "@acme"
internal_prefixes:
  - acme-   # comment
allowed_registries:
  - registry.npmjs.org
  - npm.acme.internal
allow:
  - package: npm:left-pad
    rule: cus201
    until: 2027-01-31
    reason: "vetted # not a comment"
  - rule: CUS103
`
	cfg, err := Parse(strings.NewReader(src), Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CooldownHours != 48 || cfg.NewcomerDays != 14 || cfg.MinWeeklyDownloads != 1000 || !cfg.Strict || cfg.FailOn != "warn" || cfg.AgentMode {
		t.Fatalf("scalars: %+v", cfg)
	}
	if strings.Join(cfg.TrustedActionOwners, ",") != "actions,github,my-org" {
		t.Fatalf("inline list: %v", cfg.TrustedActionOwners)
	}
	if cfg.InternalScopes[0] != "@acme" || cfg.InternalPrefixes[0] != "acme-" || len(cfg.AllowedRegistries) != 2 {
		t.Fatalf("block lists: %+v", cfg)
	}
	if len(cfg.Allow) != 2 || cfg.Allow[0].Rule != "CUS201" || cfg.Allow[0].Reason != "vetted # not a comment" {
		t.Fatalf("allow: %+v", cfg.Allow)
	}
	if cfg.IgnorePaths == nil {
		t.Fatal("defaults for unset keys must be kept")
	}
}

func TestParseErrors(t *testing.T) {
	for _, src := range []string{
		"cooldown_hours: soon\n",
		"unknown_key: 1\n",
		"fail_on: maybe\n",
		"allow:\n  - until: 2027-01-01\n",
		"allow:\n  - package: x\n    until: tomorrow\n",
		"  indented: 1\n",
	} {
		if _, err := Parse(strings.NewReader(src), Defaults()); err == nil {
			t.Errorf("expected error for %q", src)
		}
	}
}

func TestAllowMatches(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	a := Allow{Package: "left-pad", Until: time.Date(2026, 12, 1, 23, 59, 59, 0, time.UTC)}
	if !a.Matches("CUS201", "npm:left-pad@1.3.0", now) {
		t.Error("bare name should match ecosystem:name@version")
	}
	if a.Matches("CUS201", "npm:left-pad-extra@1.0.0", now) {
		t.Error("prefix must not match")
	}
	if a.Matches("CUS201", "npm:left-pad@1.3.0", now.Add(48*time.Hour)) {
		t.Error("expired entry matched")
	}
	scoped := Allow{Package: "npm:@acme/ui", Rule: "CUS202"}
	if !scoped.Matches("CUS202", "npm:@acme/ui@2.0.0", now) || scoped.Matches("CUS201", "npm:@acme/ui@2.0.0", now) {
		t.Error("scoped/rule matching")
	}
	action := Allow{Package: "foo/bar@main"}
	if !action.Matches("CUS401", "foo/bar@main", now) {
		t.Error("action refs should match exactly")
	}
}
