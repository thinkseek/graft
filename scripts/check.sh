#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v go >/dev/null 2>&1 && [ -x /data00/spawn-toolchain/bin/go ]; then
  export PATH="/data00/spawn-toolchain/bin:$PATH"
fi

echo "==> [G1] gofmt + go vet"
unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
  echo "unformatted Go files:" >&2
  echo "$unformatted" >&2
  exit 1
fi
go vet ./...

echo "==> [G2] zero-dependency check + static build"
if grep -q '^require ' go.mod; then
  echo "unexpected external dependency in go.mod; review against SPINE zero-bloat rule" >&2
  exit 1
fi
tmpbin="$(mktemp -d "${TMPDIR:-/data01/tmp}/graft-check-XXXXXX")"
trap 'python3 -c "import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)" "$tmpbin"' EXIT
CGO_ENABLED=0 go build -o "$tmpbin/graftd" ./cmd/graftd
CGO_ENABLED=0 go build -o "$tmpbin/graft" ./cmd/graft
CGO_ENABLED=0 go build -o "$tmpbin/graft-git" ./cmd/graft-git

echo "==> [G3] unit + real Git Smart HTTP E2E tests (-race -count=1)"
go test -race -count=1 ./...

echo "==> [G4] hygiene & zero-trailer guard"
if git rev-parse --verify HEAD >/dev/null 2>&1; then
  if git log -n 20 --format='%B' | grep -Eiq 'Co-Authored-By:|Generated with'; then
    echo "forbidden AI attribution trailer detected in git history" >&2
    exit 1
  fi
fi

echo "ALL CHECKS PASSED"
