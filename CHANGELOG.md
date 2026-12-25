# Changelog

## Unreleased

- The GitHub Action could not be loaded: a mistake in `action.yml` stopped it before it ran. It works now.
- Python: an import that only a type checker reads (`if TYPE_CHECKING:`) no longer has to be a declared dependency. A name that does not exist is still reported.

## v0.1.0 — 2026-12-01

First public release.

- Ecosystems: npm, pnpm, Yarn (v1 and Berry), Bun; pip requirements, Poetry, uv, Pipenv, pyproject.toml.
- Layer 1, import scanner: missing packages (slopsquatting), newcomer imports, phantom dependencies, computed and URL imports.
- Layer 2, package gate: release cooldown, newcomer score, look-alike names, OSV malware and vulnerabilities, dependency confusion, unpublished/yanked/deprecated versions.
- Layer 3, release diff: new or changed install hooks.
- Layer 6, pipeline hardening: unpinned actions, pull_request_target checkouts, write-all permissions, lockfile integrity, unexpected package sources.
- AI agent mode, expiring allow list, text/Markdown/JSON/SARIF output, `customs fix` cooldown writer.
- GitHub Action with PR comment, job summary and SARIF.
