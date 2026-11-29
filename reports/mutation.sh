#!/usr/bin/env bash
# Pruebas de mutación de la biblioteca con gremlins. Los pasos de preparación
# están explicados en reports/mutation.md, sección "Cómo se ejecuta".
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

skip=$(grep '^Test' reports/known-failures.txt | python3 -c '
import re, sys
element = lambda s: "^" + re.escape(s) + "$"
print("|".join("/".join(map(element, t.strip().split("/"))) for t in sys.stdin))
')
go test -count=1 -skip "$skip" . > /dev/null || { echo "hay pruebas que fallan y no están en known-failures.txt" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git ls-files -z | xargs -0 cp --parents -t "$work"
cd "$work"
GOFLAGS="-count=1 -skip=$skip" gremlins unleash --workers 8 --timeout-coefficient 10 -S lt .
