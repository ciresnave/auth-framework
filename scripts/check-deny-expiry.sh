#!/usr/bin/env bash
# cargo-deny does not read dates, so an ignore whose reason says "expires YYYY-MM-DD" would stay
# suppressed forever. This fails the day after that date. Usage: check-deny-expiry.sh [deny.toml]
# TODAY=YYYY-MM-DD overrides the clock (UTC) for testing.
set -euo pipefail
file=${1:-deny.toml}
today=${TODAY:-$(date -u +%F)}
[ -r "$file" ] || { echo "cannot read $file" >&2; exit 2; }
status=0
count=0
while IFS= read -r line || [ -n "$line" ]; do
    [[ $line =~ ^[[:space:]]*\{.*expires ]] || continue
    if ! [[ $line =~ expires\ ([0-9]{4}-[0-9]{2}-[0-9]{2}) ]]; then
        echo "no 'expires YYYY-MM-DD' date in: $line" >&2
        status=1
        continue
    fi
    until=${BASH_REMATCH[1]}
    count=$((count + 1))
    if [[ $today > $until ]]; then
        [[ $line =~ id\ =\ \"([^\"]+)\" ]] && id=${BASH_REMATCH[1]} || id=$line
        echo "expired ignore: $id (expires $until, today $today)" >&2
        status=1
    fi
done < "$file"
echo "$count dated ignore(s) checked against $today"
exit $status
