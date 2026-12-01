package fix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCooldownNPM(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{}`), 0o644)
	os.WriteFile(filepath.Join(dir, ".npmrc"), []byte("save-exact=true"), 0o644)

	ch, err := Cooldown(dir, 3, true)
	if err != nil || len(ch) != 1 || !strings.HasPrefix(ch[0].Action, "would be") {
		t.Fatalf("dry run: %+v %v", ch, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, ".npmrc")); strings.Contains(string(b), "min-release-age") {
		t.Fatal("dry run wrote the file")
	}
	if _, err := Cooldown(dir, 3, false); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, ".npmrc"))
	if !strings.Contains(string(b), "save-exact=true\n") || !strings.Contains(string(b), "min-release-age=3\n") {
		t.Fatalf(".npmrc:\n%s", b)
	}
	// Idempotent.
	if ch, _ := Cooldown(dir, 7, false); len(ch) != 0 {
		t.Fatalf("second run changed %+v", ch)
	}
}

func TestCooldownPnpmAndYarn(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{}`), 0o644)
	os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\n"), 0o644)
	if _, err := Cooldown(dir, 2, false); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "pnpm-workspace.yaml"))
	if !strings.Contains(string(b), "minimumReleaseAge: 2880") {
		t.Fatalf("pnpm: %s", b)
	}
	if _, err := os.Stat(filepath.Join(dir, ".npmrc")); err == nil {
		t.Fatal("pnpm project should not get npm setting")
	}

	ydir := t.TempDir()
	os.WriteFile(filepath.Join(ydir, "package.json"), []byte(`{}`), 0o644)
	os.WriteFile(filepath.Join(ydir, "yarn.lock"), []byte("__metadata:\n  version: 8\n"), 0o644)
	if _, err := Cooldown(ydir, 3, false); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(ydir, ".yarnrc.yml"))
	if !strings.Contains(string(b), `npmMinimalAgeGate: "3d"`) {
		t.Fatalf("yarn: %s", b)
	}
}
