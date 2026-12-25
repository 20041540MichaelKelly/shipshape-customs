#!/usr/bin/env bash
# Reproduces the README scenario: an AI agent's PR that adds a made-up Python
# import, a brand-new risky npm package, a fresh release with a new postinstall
# hook, and an unpinned GitHub Action. Uses simulated registry data, so it runs
# offline and gives the same result every time.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
customs="${CUSTOMS:-$root/customs}"
case "$customs" in /*) ;; *) customs="$PWD/$customs" ;; esac # it moves to another folder below
[ -x "$customs" ] || (cd "$root" && go build -o customs ./cmd/customs)

repo="$(mktemp -d)"
trap 'rm -rf "$repo"' EXIT
cd "$repo"
g() { git -c user.name="${GIT_NAME:-dev}" -c user.email="${GIT_EMAIL:-dev@example.com}" -c commit.gpgsign=false "$@"; }

git init -q -b main
cat > package.json <<'JSON'
{"name":"shop","private":true,"dependencies":{"fetchwell":"^2.4.0","next-auth":"^4","react":"^18"}}
JSON
lock() {
cat <<JSON
{"name":"shop","lockfileVersion":3,"packages":{
 "":{"name":"shop","dependencies":{"fetchwell":"^2.4.0","next-auth":"^4","react":"^18"}},
 "node_modules/fetchwell":{"version":"$1","resolved":"https://registry.npmjs.org/fetchwell/-/fetchwell-$1.tgz","integrity":"sha512-fw$1"},
 "node_modules/next-auth":{"version":"4.24.10","resolved":"https://registry.npmjs.org/next-auth/-/next-auth-4.24.10.tgz","integrity":"sha512-na"},
 "node_modules/react":{"version":"18.3.1","resolved":"https://registry.npmjs.org/react/-/react-18.3.1.tgz","integrity":"sha512-r"}
}}
JSON
}
lock 2.4.1 > package-lock.json
mkdir -p app/lib api .github/workflows
printf "import React from 'react'\nexport default function Page() { return null }\n" > app/page.tsx
printf "fastapi==0.115.0\n" > api/requirements.txt
printf "import fastapi\napp = fastapi.FastAPI()\n" > api/main.py
printf "name: ci\non: [pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n" > .github/workflows/ci.yml
g add . && g commit -qm "Shop"

g checkout -qb ai/auth-and-invoices
lock 2.5.0 > package-lock.json
cat > app/lib/session.ts <<'TS'
import { getServerSession } from 'next-auth'
import { refreshSession } from 'next-auth-session-helper'

export async function session() {
  return refreshSession(await getServerSession())
}
TS
cat > api/invoices.py <<'PY'
import fastapi
from fastpdf_render import render_invoice

router = fastapi.APIRouter()
PY
printf "      - uses: some-org/setup-pdf@v2\n" >> .github/workflows/ci.yml
g add . && g commit -qm "Add auth + PDF invoices" -m "Co-Authored-By: Claude <noreply@anthropic.com>"

set +e
"$customs" scan --base main \
  --registry-fixture "$here/demo-registry.json" \
  --now 2026-03-31T15:00:00Z --cache-dir "" "$@"
code=$?
set -e
echo "exit code: $code"
