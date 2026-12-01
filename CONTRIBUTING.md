# Contributing

Thanks for helping make dependency attacks harder.

## Setup

Customs is plain Go with no third-party dependencies.

```bash
git clone https://github.com/20041540MichaelKelly/shipshape-customs
cd shipshape-customs
make test        # unit + end-to-end tests (needs git on PATH)
make vet         # go vet + gofmt check
make demo        # run the scenario from the README against simulated registry data
```

## Layout

| Path | What it is |
| --- | --- |
| `cmd/customs` | CLI entry point |
| `internal/ecosystem/{npm,python}` | Language adapters: lockfiles, manifests, imports |
| `internal/registry` | npm / PyPI / OSV clients, disk cache, test fixtures |
| `internal/checks` | The rules (`rules.go`) and the engine that runs them |
| `internal/scan` | Turns a git repo into engine input |
| `internal/report` | Text, Markdown, JSON and SARIF output |
| `internal/fix` | `customs fix` cooldown writer |

## Adding a language

Implement `ecosystem.Adapter` (lockfile parser, manifest parser, import parser, name normaliser), register it in `scan.Adapters()`, add a registry client case in `internal/registry/http.go`, and add tests with real-world lockfile samples.

## Adding a rule

1. Add it to `checks.Rules` with a stable `CUSnnn` id.
2. Emit it from the engine with a clear title, why and fix.
3. Add a test in `internal/checks/engine_test.go`.
4. Run `make docs` to regenerate `docs/rules.md`.

Every rule must be quiet on ordinary PRs. If a rule would fire on a normal dependency bump, it should be Info or tied to stronger signals.

## Pull requests

Keep PRs focused, include tests, and run `make test vet` before pushing.
