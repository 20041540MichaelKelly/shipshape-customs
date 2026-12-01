# Security policy

## Reporting a vulnerability in Customs

Please do not open a public issue. Use GitHub's private vulnerability reporting
(**Security → Report a vulnerability**) on this repository. You should get a reply within 7 days.

Examples of in-scope issues: a crafted lockfile, import or workflow that makes Customs
pass a change it should block, crash the scan, or execute code.

## Reporting a malicious package

Customs does not host package data. Report malicious packages to the registry
(npm: `npm report`, PyPI: the project's "Report project as malware" link) and to
[OSV](https://osv.dev) via the OpenSSF malicious-packages repository so every tool benefits.
