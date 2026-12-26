#!/bin/sh
set -eu

if [ $# -ne 1 ]; then
    echo "Usage: $0 <coverage.out>" >&2
    exit 2
fi

module=$(go list -m)
status=0

min_for() {
    case "$1" in
        internal/config|internal/device/climate|internal/oauth|internal/yandex) echo 90 ;;
        cmd/alisa-ha-adapter|cmd/alisa-ha-broker|internal/broker|internal/brokerclient|internal/brokerproto|internal/device|internal/device/thermostat|internal/homeassistant|internal/storage) echo 85 ;;
        *) echo 80 ;;
    esac
}

for pkg in $(go list ./cmd/... ./internal/...); do
    rel=${pkg#"$module/"}
    min=$(min_for "$rel")
    # Match exact package files (pkg/<file>.go) so subpackages cannot mask each other.
    awk -v prefix="$pkg/" -v rel="$rel" -v min="$min" '
        index($1, prefix) == 1 && index(substr($1, length(prefix) + 1), "/") == 0 {
            total += $2
            if ($3 > 0) covered += $2
        }
        END {
            if (!total) {
                print rel ": no statement coverage data"
                exit 1
            }
            printf "%s: %d/%d statements (%.2f%%, minimum %d%%)\n", rel, covered, total, 100 * covered / total, min
            if (100 * covered < min * total) exit 1
        }
    ' "$1" || status=1
done

exit "$status"
