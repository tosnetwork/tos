#!/bin/sh
# Parity check for the .tos DNS contracts against the reference contracts they
# were adapted from (see doc/tos-blockchain/DNS.md §6.1).
#
# The .tos contracts differ from the reference in one reviewed respect: the
# auction start time is deployment data (Collection storage, handed to each
# Domain Item in the deployment message and kept in Item storage) instead of a
# compile-time constant. Every line of that difference is committed under
# parity/ as one patch per file, and this script fails on any other line.
#
# It fetches the reference repository and verifies:
#   1. op-codes.fc, params.fc and stdlib.fc are byte-identical to the pinned
#      reference commit;
#   2. dns-utils.fc, nft-collection.fc and nft-item.fc differ from the pinned
#      commit by exactly the committed parity/<file>.diff, no line more and no
#      line less;
#   3. the reference main branch has not moved past the pinned commit: new
#      reference commits require an explicit review before release.
#
# Exit codes: 0 = parity holds and the reference is unchanged; 1 = a
# byte-identical file drifted, or a patched file differs from its committed
# patch; 2 = the reference main branch has new commits to review;
# 3 = environment/network failure.
#
# Usage: ./check-upstream-parity.sh [<reference-git-url>]
#   UPDATE_EXPECTED=1 rewrites parity/*.diff from the current sources. Use it
#   only for an intended, reviewed change; the rewritten patches are part of
#   that change's diff.
set -eu

UPSTREAM_URL="${1:-https://github.com/ton-blockchain/dns-contract.git}"
PINNED_COMMIT="d08131031fb659d2826cccc417ddd9b98476f814"
HERE="$(cd "$(dirname "$0")" && pwd)"

IDENTICAL_FILES="op-codes.fc params.fc stdlib.fc"
PATCHED_FILES="dns-utils.fc nft-collection.fc nft-item.fc"

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT INT TERM

if ! git clone --quiet "$UPSTREAM_URL" "$WORKDIR/upstream" 2>/dev/null; then
  echo "FAIL: cannot clone the reference repository $UPSTREAM_URL" >&2
  exit 3
fi

UP="$WORKDIR/upstream"
UPSTREAM_HEAD="$(git -C "$UP" rev-parse origin/main)"

if ! git -C "$UP" cat-file -e "$PINNED_COMMIT" 2>/dev/null; then
  echo "FAIL: pinned commit $PINNED_COMMIT not found in the reference repository" >&2
  exit 3
fi
git -C "$UP" checkout --quiet "$PINNED_COMMIT"

status=0

# 1. byte-identical files
for f in $IDENTICAL_FILES; do
  if [ ! -f "$UP/func/$f" ] || [ ! -f "$HERE/func/$f" ]; then
    echo "FAIL: func/$f is missing on one side" >&2
    exit 3
  fi
  if cmp -s "$HERE/func/$f" "$UP/func/$f"; then
    echo "OK   func/$f is byte-identical to the pinned reference commit"
  else
    echo "DRIFT func/$f differs from the pinned reference commit:" >&2
    diff -u "$UP/func/$f" "$HERE/func/$f" >&2 || true
    status=1
  fi
done

# 2. patched files: the difference must be exactly the committed patch.
# The patch body starts at the first hunk header, so it carries no paths,
# blob ids or timestamps and is the same on every machine.
patch_body() {
  # git exits 1 when the files differ, which is the expected case here
  git -c core.autocrlf=false diff --no-index --no-color --no-ext-diff \
      --diff-algorithm=myers -U3 "$UP/func/$1" "$HERE/func/$1" \
    | awk 'found || /^@@ / { found = 1; print }' || true
}

for f in $PATCHED_FILES; do
  if [ ! -f "$UP/func/$f" ] || [ ! -f "$HERE/func/$f" ]; then
    echo "FAIL: func/$f is missing on one side" >&2
    exit 3
  fi
  expected="$HERE/parity/$f.diff"
  patch_body "$f" > "$WORKDIR/$f.diff"
  if [ "${UPDATE_EXPECTED:-0}" = "1" ]; then
    cp "$WORKDIR/$f.diff" "$expected"
    echo "WROTE parity/$f.diff"
    continue
  fi
  if [ ! -s "$expected" ]; then
    echo "DRIFT parity/$f.diff is missing or empty: func/$f has no reviewed difference on record" >&2
    status=1
  elif cmp -s "$WORKDIR/$f.diff" "$expected"; then
    echo "OK   func/$f differs from the pinned reference commit by exactly parity/$f.diff ($(grep -c '^[-+]' "$expected") changed lines)"
  else
    echo "DRIFT func/$f differs from the reference by something other than parity/$f.diff:" >&2
    diff -u "$expected" "$WORKDIR/$f.diff" >&2 || true
    status=1
  fi
done

echo "NOTE func/root-dns.fc is an intentional single-zone adaptation (reviewed source change)"

# 3. reference movement
if [ "$UPSTREAM_HEAD" != "$PINNED_COMMIT" ]; then
  echo "REVIEW the reference main branch is at $UPSTREAM_HEAD (pinned: $PINNED_COMMIT):" >&2
  git -C "$UP" log --oneline "$PINNED_COMMIT..$UPSTREAM_HEAD" >&2 || true
  echo "REVIEW classify each reference change (security/compatibility/economics/tooling) before release" >&2
  [ "$status" -eq 0 ] && status=2
else
  echo "OK   the reference main branch is exactly the pinned commit"
fi

exit "$status"
