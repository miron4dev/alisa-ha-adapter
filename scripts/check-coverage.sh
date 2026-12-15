#!/bin/sh
set -eu

module=$(go list -m)
status=0
for dir in internal/device internal/mapping internal/oauth; do
    if [ ! -d "$dir" ]; then
        echo "$dir: not implemented"
        continue
    fi

    # Compare statement counts directly so rounding cannot turn 79.99% into a pass.
    awk -v prefix="$module/$dir/" -v dir="$dir" '
        index($1, prefix) == 1 {
            total += $2
            if ($3 > 0) covered += $2
        }
        END {
            if (!total) {
                print dir ": no statement coverage data"
                exit 1
            }
            printf "%s: %d/%d statements (%.2f%%, minimum 80%%)\n", dir, covered, total, 100 * covered / total
            if (100 * covered < 80 * total) exit 1
        }
    ' "$1" || status=1
done
exit "$status"
