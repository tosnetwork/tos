#!/bin/sh
# The deployment tool must not let a launch instant be chosen by accident:
# no default start time, no malformed or out-of-range value, and no start time
# in the past unless the operator says so. Runs deploy/gen-deploy.fif in a
# scratch copy, so no artifact lands in the working tree.
#
# Needs `fift` on PATH and FIFTPATH set, as for gen-deploy.fif itself.
set -eu

HERE="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT INT TERM
mkdir -p "$WORK/func"
cp -R "$HERE/deploy" "$WORK/deploy"
cp -R "$HERE/func/build" "$WORK/func/build"
rm -f "$WORK"/func/build/*.boc "$WORK"/func/build/*.addr
cd "$WORK"

NOW="$(date +%s)"
FUTURE=$((NOW + 86400))
PAST=$((NOW - 3 * 2592000 - 5))
failures=0

# Whether any artifact file is present. Each path is tested on its own: one
# leftover file of either kind is an artifact, whatever the other kind shows.
any_artifact() {
  for path in func/build/*.boc func/build/*.addr; do
    if [ -e "$path" ]; then return 0; fi
  done
  return 1
}

# The check above must see a partial artifact set: a lone file of either kind.
for lone in func/build/control.boc func/build/control.addr; do
  rm -f func/build/*.boc func/build/*.addr
  if any_artifact; then
    echo "FAIL artifact check reports artifacts in a clean directory" >&2
    failures=$((failures + 1))
  fi
  : > "$lone"
  if any_artifact; then
    echo "OK   artifact check sees a lone ${lone##*.} file"
  else
    echo "FAIL artifact check misses a lone ${lone##*.} file" >&2
    failures=$((failures + 1))
  fi
  rm -f "$lone"
done

# expect <exit code> <"artifacts"|"none"> <text the output must contain> <args...>
expect() {
  want="$1"; artifacts="$2"; text="$3"; shift 3
  rm -f func/build/*.boc func/build/*.addr
  set +e
  out="$(fift -s deploy/gen-deploy.fif "$@" 2>&1)"
  got=$?
  set -e
  ok=1
  [ "$got" -eq "$want" ] || ok=0
  printf '%s' "$out" | grep -F -q -- "$text" || ok=0
  if [ "$artifacts" = "artifacts" ]; then
    [ -s func/build/collection-state-init.boc ] && [ -s func/build/root-state-init.boc ] || ok=0
  else
    if any_artifact; then ok=0; fi
  fi
  if [ "$ok" -eq 1 ]; then
    echo "OK   [$*] -> exit $got"
  else
    echo "FAIL [$*]: exit $got (want $want), artifacts expected: $artifacts, text expected: $text" >&2
    printf '%s\n' "$out" | tail -5 >&2
    failures=$((failures + 1))
  fi
}

# no start time, or too many arguments: usage, nothing written
expect 1 none "usage:"
expect 1 none "usage:" "$FUTURE" a b c
# not a decimal unix time in seconds
expect 2 none "must be a decimal unix time" abc
expect 2 none "must be a decimal unix time" -5
expect 2 none "must be a decimal unix time" 0x6b3b0000
expect 2 none "must be a decimal unix time" 1.8e9
# outside the range the Collection accepts
expect 2 none "before 2020-01-01" 0
expect 2 none "before 2020-01-01" 1577836799
expect 2 none "after 2100-01-01" 4102444801
expect 2 none "after 2100-01-01" "${FUTURE}000"
expect 2 none "before 2020-01-01" 0 allow-elapsed
# a start time that has passed is refused unless the operator allows it
expect 2 none "REFUSED" "$PAST"
expect 2 none "REFUSED" "$NOW"
expect 0 artifacts "allow-elapsed: the start time is in the past; 3 month(s)" "$PAST" allow-elapsed
expect 0 artifacts "<- now" "$PAST" allow-elapsed
# a future start time needs no flag and prints the schedule
expect 0 artifacts "launch ramp" "$FUTURE"
expect 0 artifacts "registration opens in" "$FUTURE" https://example.org/collection.json
# option mistakes
expect 2 none "allow-elapsed given twice" "$PAST" allow-elapsed allow-elapsed
expect 2 none "more than one collection content url" "$FUTURE" https://a.example https://b.example

# the start time and the content URL each change the Collection and Root address
addresses() {
  fift -s deploy/gen-deploy.fif "$@" 2>/dev/null | grep -E '^(collection address|root address \(ConfigParam 4 value\)):'
}
a="$(addresses "$FUTURE")"
b="$(addresses "$((FUTURE + 1))")"
c="$(addresses "$FUTURE" https://example.org/collection.json)"
d="$(addresses "$FUTURE")"
if [ -n "$a" ] && [ "$a" = "$d" ] && [ "$a" != "$b" ] && [ "$a" != "$c" ]; then
  echo "OK   addresses are deterministic and follow the start time and the content URL"
else
  echo "FAIL addresses do not follow the deployment data" >&2
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures deployment tool check(s) failed" >&2
  exit 1
fi
echo "OK"
