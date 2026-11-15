#!/bin/sh
# Check the relmap adapter: every row of records/expect.txt and
# ready/expect.txt, each rendered stream against what the report crate
# renders from its outcome script today, and the usage refusals.
# Usage: run.sh <webprobe-relmap-adapter> <webprobe-report-replay>
set -u
adapter=${1:?usage: run.sh <webprobe-relmap-adapter> <webprobe-report-replay>}
replay=${2:?usage: run.sh <webprobe-relmap-adapter> <webprobe-report-replay>}
dir=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
out=$tmp/out
err=$tmp/err
cases=0
failed=0

ok() {
    cases=$((cases + 1))
    echo "ok   $1"
}

fail() { # name why
    cases=$((cases + 1))
    failed=$((failed + 1))
    echo "FAIL $1: $2"
}

# The exit and the stderr of the adapter run just made; prints why
# they are wrong, or nothing.
unexpected() { # code expected-exit stderr-substring-or-dash
    if [ "$1" -ne "$2" ]; then
        echo "exit $1, expected $2: $(cat "$err")"
    elif [ "$3" = "-" ] && [ -s "$err" ]; then
        echo "stderr is not empty: $(cat "$err")"
    elif [ "$3" != "-" ] && ! grep -qF -- "$3" "$err"; then
        echo "stderr lacks \"$3\": $(cat "$err")"
    fi
}

# ---- records ---------------------------------------------------------------

streams=" "
wanted=" "
while IFS= read -r line; do
    case $line in '#'* | '') continue ;; esac
    # shellcheck disable=SC2086
    set -- $line
    name=$1 stream=$2 code=$3 want=$4
    shift 4
    text=$*
    streams="$streams$stream.ndjson "
    if [ "$code" = "-" ]; then
        "$adapter" records --case landing.kdl <"$dir/records/$stream.ndjson" >"$out" 2>"$err"
    else
        "$adapter" records --case landing.kdl --exit "$code" <"$dir/records/$stream.ndjson" >"$out" 2>"$err"
    fi
    why=$(unexpected $? "$want" "$text")
    if [ -z "$why" ] && [ "$want" -eq 0 ]; then
        wanted="$wanted$name.records "
        cmp -s "$out" "$dir/records/$name.records" || why="stdout is not $name.records: $(cat "$out")"
    elif [ -z "$why" ] && [ -s "$out" ]; then
        why="a refused stream still printed: $(cat "$out")"
    fi
    if [ -z "$why" ]; then ok "records/$name"; else fail "records/$name" "$why"; fi
done <"$dir/records/expect.txt"

for file in "$dir"/records/*.ndjson; do
    case $streams in
    *" $(basename "$file") "*) ;;
    *) fail "records/$(basename "$file")" "no expect.txt row reads it" ;;
    esac
done
for file in "$dir"/records/*.records; do
    case $wanted in
    *" $(basename "$file") "*) ;;
    *) fail "records/$(basename "$file")" "no passing expect.txt row prints it" ;;
    esac
done

# A rendered stream is only evidence while the report crate still
# writes it: each is rendered again and compared.
for script in "$dir"/records/*.outcome; do
    name=$(basename "$script" .outcome)
    XDG_STATE_HOME="$tmp/state" "$replay" --format ndjson --level steps "$script" >"$out" 2>"$err"
    if cmp -s "$out" "$dir/records/$name.ndjson"; then
        ok "rendered/$name"
    else
        fail "rendered/$name" "$name.ndjson is not what the report crate renders from $name.outcome"
    fi
done

# ---- ready -----------------------------------------------------------------

mkdir "$tmp/bin"
cat >"$tmp/bin/webprobe" <<'STAND_IN'
#!/bin/sh
[ "$*" = "doctor --format json" ] || exit 6
echo "webprobe: every failing check, whichever class it speaks for" >&2
cat "$DOCTOR_ANSWER"
exit "$DOCTOR_EXIT"
STAND_IN
chmod +x "$tmp/bin/webprobe"

while IFS= read -r line; do
    case $line in '#'* | '') continue ;; esac
    # shellcheck disable=SC2086
    set -- $line
    name=$1 document=$2 doctor=$3 via=$4 class=$5 want=$6
    shift 6
    text=$*
    export DOCTOR_ANSWER="$dir/ready/$document.json" DOCTOR_EXIT="$doctor"
    case $via in
    flag) "$adapter" ready --class "$class" --webprobe "$tmp/bin/webprobe" >"$out" 2>"$err" ;;
    env) WEBPROBE_BINARY_PATH="$tmp/bin/webprobe" "$adapter" ready --class "$class" >"$out" 2>"$err" ;;
    path) PATH="$tmp/bin:$PATH" "$adapter" ready --class "$class" >"$out" 2>"$err" ;;
    missing) "$adapter" ready --class "$class" --webprobe "$tmp/bin/absent" >"$out" 2>"$err" ;;
    *) false ;;
    esac
    code=$?
    if [ "$want" -eq 0 ]; then said=$out; else said=$err; fi
    if [ "$code" -ne "$want" ]; then
        fail "ready/$name" "exit $code, expected $want: $(cat "$err")"
    elif ! grep -qF -- "$text" "$said"; then
        fail "ready/$name" "the output lacks \"$text\": $(cat "$said")"
    elif [ "$want" -ne 0 ] && [ -s "$out" ]; then
        fail "ready/$name" "a class that is not ready still printed: $(cat "$out")"
    else
        ok "ready/$name"
    fi
done <"$dir/ready/expect.txt"

# ---- usage -----------------------------------------------------------------

usage() { # name adapter-args...
    name=$1
    shift
    "$adapter" "$@" </dev/null >"$out" 2>"$err"
    code=$?
    if [ "$code" -ne 6 ]; then
        fail "usage/$name" "exit $code, expected 6: $(cat "$err")"
    elif [ -s "$out" ]; then
        fail "usage/$name" "a usage error still printed: $(cat "$out")"
    else
        ok "usage/$name"
    fi
}
usage records-without-case records
usage records-empty-case records --case ""
usage records-exit-not-a-code records --case landing.kdl --exit 256
usage ready-without-class ready
usage ready-unknown-class ready --class heavy
usage no-subcommand

echo "$cases cases, $failed failed"
[ "$failed" -eq 0 ]
