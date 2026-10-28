#!/bin/sh
# Check every manifest fixture against expect.txt with `xtask manifest
# --check --file`, then the committed manifest. Usage: run.sh <xtask>
set -u
xtask=${1:?usage: run.sh <xtask binary>}
dir=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$dir/../../.." && pwd)
err=$(mktemp)
trap 'rm -f "$err"' EXIT
cases=0
failed=0
listed=" "

check() { # file expected-exit stderr-substring-or-dash
    "$xtask" manifest --check --file "$1" >/dev/null 2>"$err"
    code=$?
    cases=$((cases + 1))
    name=$(basename "$1")
    if [ "$code" -ne "$2" ]; then
        echo "FAIL $name: exit $code, expected $2: $(cat "$err")"
        failed=$((failed + 1))
    elif [ "$3" != "-" ] && ! grep -qF -- "$3" "$err"; then
        echo "FAIL $name: stderr lacks \"$3\": $(cat "$err")"
        failed=$((failed + 1))
    else
        echo "ok   $name: exit $code ${3#-}"
    fi
}

while IFS= read -r line; do
    case $line in '#'* | '') continue ;; esac
    name=$(echo "$line" | awk '{print $1}')
    want=$(echo "$line" | awk '{print $2}')
    reason=$(echo "$line" | sed -E 's/^[^ ]+ +[^ ]+ +//')
    listed="$listed$name "
    check "$dir/$name" "$want" "$reason"
done <"$dir/expect.txt"

for file in "$dir"/*.json; do
    case $listed in
    *" $(basename "$file") "*) ;;
    *)
        echo "FAIL $(basename "$file") is listed in no expect.txt row"
        failed=$((failed + 1))
        ;;
    esac
done

check "$root/tools/webprobe/browsers.manifest.json" 0 -

if [ "$cases" -le 1 ]; then
    echo "FAIL no fixture cases ran"
    exit 1
fi
echo "$cases cases, $failed failed"
[ "$failed" -eq 0 ]
