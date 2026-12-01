// Package fix writes release-cooldown settings into package manager configs,
// so local installs get the same protection as CI.
package fix

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Change is one edit Fix made (or would make in dry-run mode).
type Change struct {
	File   string
	Action string
}

// Cooldown adds a minimum release age of days to every package manager found in dir.
//
//   - npm 11.10+:   .npmrc              min-release-age=<days>
//   - pnpm 10.16+:  pnpm-workspace.yaml minimumReleaseAge: <minutes>
//   - Yarn 4.10+:   .yarnrc.yml         npmMinimalAgeGate: "<days>d"
//
// Existing settings are left alone. dryRun reports without writing.
func Cooldown(dir string, days int, dryRun bool) ([]Change, error) {
	if days <= 0 {
		return nil, fmt.Errorf("days must be positive")
	}
	var changes []Change
	has := func(name string) bool {
		_, err := os.Stat(filepath.Join(dir, name))
		return err == nil
	}
	npmLike := has("package.json")
	usesPnpm := has("pnpm-lock.yaml") || has("pnpm-workspace.yaml")
	usesYarnBerry := has(".yarnrc.yml") || (has("yarn.lock") && isBerry(filepath.Join(dir, "yarn.lock")))

	if npmLike && !usesPnpm && !usesYarnBerry {
		c, err := ensureLine(filepath.Join(dir, ".npmrc"), regexp.MustCompile(`(?m)^\s*min-release-age\s*=`),
			fmt.Sprintf("# Added by shipshape-customs: skip versions younger than %d days (npm 11.10+)\nmin-release-age=%d\n", days, days), dryRun)
		if err != nil {
			return changes, err
		}
		if c != "" {
			changes = append(changes, Change{".npmrc", c})
		}
	}
	if usesPnpm {
		c, err := ensureLine(filepath.Join(dir, "pnpm-workspace.yaml"), regexp.MustCompile(`(?m)^minimumReleaseAge\s*:`),
			fmt.Sprintf("# Added by shipshape-customs: skip versions younger than %d days (pnpm 10.16+, in minutes)\nminimumReleaseAge: %d\n", days, days*1440), dryRun)
		if err != nil {
			return changes, err
		}
		if c != "" {
			changes = append(changes, Change{"pnpm-workspace.yaml", c})
		}
	}
	if usesYarnBerry {
		c, err := ensureLine(filepath.Join(dir, ".yarnrc.yml"), regexp.MustCompile(`(?m)^npmMinimalAgeGate\s*:`),
			fmt.Sprintf("# Added by shipshape-customs: skip versions younger than %d days (Yarn 4.10+)\nnpmMinimalAgeGate: \"%dd\"\n", days, days), dryRun)
		if err != nil {
			return changes, err
		}
		if c != "" {
			changes = append(changes, Change{".yarnrc.yml", c})
		}
	}
	return changes, nil
}

func isBerry(lock string) bool {
	b, err := os.ReadFile(lock)
	return err == nil && strings.Contains(string(b), "__metadata:")
}

func ensureLine(path string, exists *regexp.Regexp, block string, dryRun bool) (string, error) {
	cur, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if exists.Match(cur) {
		return "", nil
	}
	action := "created with a cooldown setting"
	if len(cur) > 0 {
		action = "added a cooldown setting"
	}
	if dryRun {
		return "would be " + action, nil
	}
	out := string(cur)
	if out != "" && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	if out != "" {
		out += "\n"
	}
	out += block
	return action, os.WriteFile(path, []byte(out), 0o644)
}
