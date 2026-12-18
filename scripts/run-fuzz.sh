#!/bin/sh
set -eu

fuzztime="${FUZZTIME:-10s}"
found=0

for pkg in $(go list ./cmd/... ./internal/...); do
    list=$(go test -list '^Fuzz' "$pkg")
    targets=$(printf '%s\n' "$list" | awk '/^Fuzz/ {print $1}')
    for target in $targets; do
        found=1
        echo "Fuzzing $pkg::$target for $fuzztime"
        go test -run='^$' -fuzz="^${target}$" -fuzztime="$fuzztime" "$pkg"
    done
done

if [ "$found" -eq 0 ]; then
    echo "No Fuzz* targets found" >&2
    exit 1
fi
