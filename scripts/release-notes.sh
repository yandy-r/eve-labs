#!/usr/bin/env bash
# release-notes.sh — print one release's notes from CHANGELOG.md, or check the
# changelog's shape. Used by .github/workflows/release.yml and `make release-check`.
#
# Usage:
#   release-notes.sh [--file PATH] <vX.Y.Z | X.Y.Z>   print that version's section body
#   release-notes.sh [--file PATH] --check            check CHANGELOG.md structure
#
# The changelog follows Keep a Changelog: a `## [Unreleased]` section first,
# then one `## [X.Y.Z] - YYYY-MM-DD` section per release, newest first.
#
# Exit codes:
#   0  success
#   1  usage error, missing file, or the version has no (or an empty) section
#   2  the changelog is malformed (--check)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FILE="${SCRIPT_DIR}/../CHANGELOG.md"
MODE=""
VERSION=""

_error() {
  echo "release-notes: $*" >&2
}

usage() {
  sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --file)
      if [[ $# -lt 2 || -z "$2" ]]; then
        _error "--file requires a value"
        exit 1
      fi
      FILE="$2"
      shift 2
      ;;
    --check) MODE="check"; shift ;;
    -h | --help) usage; exit 0 ;;
    -*) _error "unknown argument: $1"; usage; exit 1 ;;
    *)
      if [[ -n "$VERSION" ]]; then
        _error "only one version is allowed"
        exit 1
      fi
      VERSION="$1"
      MODE="${MODE:-notes}"
      shift
      ;;
  esac
done

if [[ -z "$MODE" || ("$MODE" == "check" && -n "$VERSION") ]]; then
  _error "give exactly one of <version> or --check"
  usage
  exit 1
fi

if [[ ! -f "$FILE" ]]; then
  _error "no changelog at $FILE"
  exit 1
fi

if [[ "$MODE" == "check" ]]; then
  # The first level-2 heading must be [Unreleased]; every other one must be
  # `[X.Y.Z] - YYYY-MM-DD`, with no duplicate versions.
  LC_ALL=C awk '
    { sub(/\r$/, "") }
    /^## / {
      n++
      if (n == 1) {
        if ($0 != "## [Unreleased]") { print "first section must be \"## [Unreleased]\", got \"" $0 "\""; bad = 1 }
        next
      }
      if ($0 !~ /^## \[[0-9]+\.[0-9]+\.[0-9]+\] - [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) {
        print "malformed release heading \"" $0 "\" (expected \"## [X.Y.Z] - YYYY-MM-DD\")"; bad = 1; next
      }
      v = $2
      if (v in seen) { print "duplicate release heading " v; bad = 1 }
      seen[v] = 1
    }
    END {
      if (n == 0) { print "no \"## [Unreleased]\" section"; bad = 1 }
      exit bad ? 2 : 0
    }
  ' "$FILE" | while IFS= read -r line; do _error "$line"; done
  rc="${PIPESTATUS[0]}"
  exit "$rc"
fi

if [[ ! "$VERSION" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  _error "'$VERSION' is not of the form vX.Y.Z"
  exit 1
fi
VERSION="${VERSION#v}"

# Print the lines between `## [VERSION]` and the next level-2 heading (or a
# link-reference block), with leading and trailing blank lines trimmed.
NOTES="$(LC_ALL=C awk -v want="## [${VERSION}]" '
  { sub(/\r$/, "") }
  /^## / {
    if (insec) exit
    if (index($0, want) == 1 && (length($0) == length(want) || substr($0, length(want) + 1, 1) == " ")) { insec = 1; found = 1 }
    next
  }
  insec && /^\[[^]]+\]: / { exit }
  insec { lines[++n] = $0 }
  END {
    if (!found) exit 3
    first = 1; while (first <= n && lines[first] ~ /^[[:space:]]*$/) first++
    last = n; while (last >= first && lines[last] ~ /^[[:space:]]*$/) last--
    for (i = first; i <= last; i++) print lines[i]
  }
' "$FILE")" || {
  _error "CHANGELOG has no \"## [${VERSION}]\" section"
  exit 1
}

if [[ -z "$NOTES" ]]; then
  _error "the \"## [${VERSION}]\" section is empty"
  exit 1
fi

printf '%s\n' "$NOTES"
