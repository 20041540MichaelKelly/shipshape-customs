# Changelog

## Unreleased

- JavaScript: names a project gives to its own files are no longer called packages that do not exist. That covers `paths` in `tsconfig.json`, `alias` in the settings of Vite and other bundlers, and `imports` in `deno.json`, where a package can also come from JSR.
- JavaScript: an import inside a string in a test file, such as `parse('import a from "a"')`, is text and no longer called an undeclared package. Everywhere else, strings are still read.
- The GitHub Action could not be loaded: a mistake in `action.yml` stopped it before it ran. It works now.
- Python: an import that only a type checker reads (`if TYPE_CHECKING:`) no longer has to be a declared dependency. A name that does not exist is still reported.
- Imports that used to slip past are found. Python: `import a; import b`, `try: import a` and `lazy import a` (Python 3.15). JavaScript: `import{a}from'b'` as built files write it, and a `require` made with `createRequire`.
- Python: the modules new in 3.14 and 3.15 (`annotationlib`, `compression`, `profiling`) are no longer called packages that do not exist.
- Python: a script that lists its own packages in a `# /// script` block (PEP 723) has declared them. Whether they exist, and how new they are, is still checked.
- An import that was in the file before the change, and had no package behind it then either, is not held against the change. A missing package is still mentioned, one step less severely.

## v0.1.0 — 2026-12-01

First public release.

- Ecosystems: npm, pnpm, Yarn (v1 and Berry), Bun; pip requirements, Poetry, uv, Pipenv, pyproject.toml.
- Layer 1, import scanner: missing packages (slopsquatting), newcomer imports, phantom dependencies, computed and URL imports.
- Layer 2, package gate: release cooldown, newcomer score, look-alike names, OSV malware and vulnerabilities, dependency confusion, unpublished/yanked/deprecated versions.
- Layer 3, release diff: new or changed install hooks.
- Layer 6, pipeline hardening: unpinned actions, pull_request_target checkouts, write-all permissions, lockfile integrity, unexpected package sources.
- AI agent mode, expiring allow list, text/Markdown/JSON/SARIF output, `customs fix` cooldown writer.
- GitHub Action with PR comment, job summary and SARIF.
