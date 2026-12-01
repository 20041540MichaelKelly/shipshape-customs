# Shipshape Customs

**Supply-chain checks for every import, in any pull request.**
Customs stops AI-hallucinated packages, freshly hijacked releases, new install hooks and hijackable CI actions *before* they are merged, for JavaScript/TypeScript (npm, pnpm, Yarn, Bun) and Python (pip, Poetry, uv, Pipenv).

It runs entirely inside your CI job as one GitHub Action step. There is no server, no account and no signup; it only talks to the public npm, PyPI and OSV APIs.

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: 20041540MichaelKelly/shipshape-customs@v0.1.0
```

▶ **[Watch the 50-second demo](docs/demo.mp4)**

[![CI](https://github.com/20041540MichaelKelly/shipshape-customs/actions/workflows/ci.yml/badge.svg)](https://github.com/20041540MichaelKelly/shipshape-customs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

---

## Why

2025 and 2026 changed what a dependency attack looks like:

- **Self-replicating worms** (Shai-Hulud, Shai-Hulud 2.0, Miasma) steal npm and GitHub tokens from CI, then publish poisoned versions of every package the victim maintains, adding a `preinstall`/`postinstall` hook that runs on every build server.
- **Maintainer-account hijacks** of hugely popular packages ship backdoored versions that are usually caught and pulled **within hours**, yet in Datadog's study half of organisations used at least one dependency version within a day of its release.
- **Hijacked CI actions**: the `tj-actions/changed-files` tag was repointed to code that dumped secrets from 23,000+ repositories (CVE-2025-30066).
- **Slopsquatting**: in a USENIX Security 2025 study, about 20% of packages suggested by code-generating LLMs did not exist, and many of the invented names repeat. Attackers register those names and wait for AI-written code to install them.

Each of these leaves a trace in the pull request: a lockfile line, an import, a workflow line. Customs reads the diff and checks each trace.

## What it catches

Run against an AI agent's PR that "adds auth and PDF invoices":

```text
Shipshape Customs v0.1.0
diff against f159412da9 · 1 package change (0 added, 1 upgraded) · 2 source files scanned
AI agent mode: commit metadata mentions "noreply@anthropic.com" (every finding raised one level)

BLOCK   CUS102 Import of a package that does not exist: fastpdf_render
        at   api/invoices.py:2
        fix  Replace it with the real package and add that package to your manifest.

BLOCK   CUS201 fetchwell@2.5.0 was published 5h ago (cooldown is 72h)
        at   package-lock.json
        fix  Stay on 2.4.1 for now; this version clears the cooldown in 2d.

BLOCK   CUS202 Imported package next-auth-session-helper looks risky
        at   app/lib/session.ts:2
        why  Signals: first published 3d ago; 22 downloads last week; no source repository linked.

BLOCK   CUS301 fetchwell 2.4.1 → 2.5.0 adds install-time code
        why  New: postinstall: node setup_bun.js. The previous version ran nothing on install.

BLOCK   CUS401 Third-party action some-org/setup-pdf is pinned to "v2", not a commit
        at   .github/workflows/ci.yml:8

BLOCKED: 5 blocking, 0 warnings
```

*(Package names in this example are fictional. Reproduce it with `examples/demo.sh`.)*

In a PR the same result appears as a required status check, a single PR comment that is updated in place, and SARIF annotations in GitHub's Security tab.

## The layers

| Layer | Checks | Status |
| --- | --- | --- |
| **1. Import scanner** | Parses `import` / `require()` / dynamic `import()` in JS, TS, JSX, TSX, Vue, Svelte, and `import` / `from` / `__import__` / `importlib` in Python and notebooks. Flags packages that don't exist, brand-new packages, phantom (undeclared) dependencies, computed and URL imports. | ✅ v0.1 |
| **2. Package gate** | Release cooldown, newcomer score (age, downloads, no repo, look-alike name), OSV malware and vulnerabilities, dependency confusion, unpublished/yanked versions, deprecated versions. | ✅ v0.1 |
| **3. Release diff** | New or changed install hooks between the old and new version (npm lifecycle scripts; source-only PyPI releases). | ✅ hooks · full code diff planned |
| **4. Install sandbox** | Install new packages in a throwaway container and trace file, process and network activity. | Planned |
| **5. Reachable vulnerabilities** | Only fail on CVEs your code can actually call. | Planned |
| **6. Pipeline hardening** | Unpinned third-party actions, `pull_request_target` + PR checkout, `write-all` permissions, lockfile integrity tampering, packages from unexpected hosts / HTTP / git. | ✅ v0.1 |
| **7. Build egress guard** | Allow only registries during install and build. | Planned |

**AI agent mode.** If the PR author is a coding agent (Copilot, Claude, Cursor, Devin, Codex, Jules and others) or a commit carries an agent's `Co-Authored-By` trailer, every finding is raised one level. Turn it off with `agent_mode: false` or force it with `agent: true`.

Customs only looks at **what the PR changes**: new or upgraded lockfile entries, imports in changed files, and changed workflow lines. Existing code is not re-litigated on every PR, which keeps it fast and quiet.

Full rule reference: [docs/rules.md](docs/rules.md).

## Quick start

`.github/workflows/customs.yml`:

```yaml
name: customs
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write     # PR comment
  security-events: write   # SARIF upload

jobs:
  customs:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # so Customs can diff against the base branch
      - uses: 20041540MichaelKelly/shipshape-customs@v0.1.0
        id: customs
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: customs.sarif
```

Then make **customs** a required status check in your branch protection rules. That is what makes it a gate rather than a suggestion.

> Pin the action to a commit SHA in production. Customs will remind you (CUS401) if you don't.

### Action inputs

| Input | Default | |
| --- | --- | --- |
| `base` | PR base branch | Ref to diff against. On `push` with no base, Customs scans direct dependencies in full. |
| `config` | `.customs.yml` | Config file path. |
| `fail-on` | from config (`block`) | `block` or `warn`. |
| `agent` | `auto` | AI agent mode: `auto`, `true`, `false`. |
| `comment` | `true` | Post/update the PR comment. |
| `sarif` | `customs.sarif` | SARIF output path (empty to skip). |

Outputs: `blocks`, `warnings`, `failed`.

## Configuration

Everything is optional. `.customs.yml`:

```yaml
cooldown_hours: 72            # hold versions younger than this
newcomer_days: 30             # packages younger than this count as new
min_weekly_downloads: 500     # below this counts as unpopular
fail_on: block                # or warn
strict: false                 # true: unpinned actions / broad permissions / odd sources block
agent_mode: true

trusted_action_owners: [actions, github]
internal_scopes:              # must never resolve from the public registry
  - "@acme"
internal_prefixes:
  - acme-
allowed_registries:
  - registry.npmjs.org
  - files.pythonhosted.org
  - npm.acme.internal

allow:                        # every exception expires
  - package: npm:left-pad
    rule: CUS201
    until: 2027-01-31
    reason: reviewed the release diff
```

See [examples/.customs.yml](examples/.customs.yml).

## Run it locally

```bash
go install github.com/20041540MichaelKelly/shipshape-customs/cmd/customs@latest

customs scan --base origin/main          # check your branch before pushing
customs scan --format markdown           # PR-comment output
customs scan --format sarif > out.sarif
customs fix --days 3                     # add cooldown settings to .npmrc / pnpm / yarn
customs rules                            # list every rule
```

Exit codes: `0` pass, `1` blocked, `2` error.

`customs fix` writes the native cooldown setting for your package manager, so local installs are protected too: `min-release-age` (npm 11.10+), `minimumReleaseAge` (pnpm 10.16+; pnpm 11 defaults to one day), `npmMinimalAgeGate` (Yarn 4.10+). For Python, pip 26.1+ (`--uploaded-prior-to`) and uv (`exclude-newer`) offer similar controls.

## How it works

```
pull request ──► 1. diff lockfiles, manifests, changed source, workflows (per-language adapters)
             ──► 2. look up only new/changed packages: npm registry, PyPI JSON, OSV (cached)
             ──► 3. run the layers ──► Block / Warn / Info (+ agent mode, allow list)
             ──► required check · PR comment · SARIF · job summary
```

- **No server.** The binary runs on your CI runner and calls public APIs directly. Responses are cached with `actions/cache`.
- **No dependencies.** Pure Go standard library; builds in seconds.
- **Fails closed.** If a registry can't be reached, the affected packages are reported as unverified (CUS901), never silently passed.
- **Adapters.** Each ecosystem is a lockfile parser, a manifest parser and an import parser behind one interface (`internal/ecosystem`). Adding Go, Rust or Java means adding an adapter; every layer then works for it.

## Limitations

Be clear-eyed about what a PR gate can and can't do:

- An attacker who waits out the cooldown and evades the other signals can still get through. Layers 4 and 7 (sandbox and egress guard) are meant to cover that gap.
- Import parsing is lexical, not a full compiler. Exotic loaders may be missed; `CUS103` flags computed imports so they are at least visible.
- Python import names don't always match package names. A built-in table covers the common cases; others report as warnings, not blocks.
- PyPI does not expose maintainers, so the newcomer score for Python leans on age, downloads and repository links.
- Download counts for PyPI come from pypistats.org and may lag.

## Roadmap

- [ ] Release code diff: behaviour chains (read secrets → encode → send), obfuscation, binaries
- [ ] Install sandbox with file/network tracing
- [ ] Reachability analysis for known vulnerabilities
- [ ] Build egress allow-list
- [ ] Go modules, Cargo, Maven/Gradle adapters
- [ ] MCP server so coding agents can check a package before writing the import
- [ ] Prebuilt release binaries (skip the Go build step)

## Research behind it

- Spracklen et al., *We Have a Package for You! A Comprehensive Analysis of Package Hallucinations by Code Generating LLMs*, USENIX Security 2025 — [arXiv:2406.10279](https://arxiv.org/abs/2406.10279)
- Guo et al., *Understanding NPM Malicious Package Detection: A Benchmark-Driven Empirical Analysis*, 2026 — [arXiv:2603.27549](https://arxiv.org/abs/2603.27549)
- Guo et al., *Cutting the Gordian Knot: Detecting Malicious PyPI Packages via a Knowledge-Mining Framework*, 2026 — [arXiv:2601.16463](https://arxiv.org/abs/2601.16463)
- *A Reality Check on SBOM-based Vulnerability Management* — [arXiv:2511.20313](https://arxiv.org/abs/2511.20313)
- Datadog Security Labs, *Dependency cooldowns* — [securitylabs.datadoghq.com](https://securitylabs.datadoghq.com/articles/dependency-cooldowns/)
- CISA, *Supply chain compromise of tj-actions/changed-files (CVE-2025-30066)* — [cisa.gov](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066)

## Contributing

Issues and PRs are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability in Customs itself, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 Michael Kelly. Part of the [Shipshape](https://shipshapek8s.com) family of CI checks.
