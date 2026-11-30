#!/usr/bin/env bash
# check_links.sh: fail when a Markdown file links to a local file that does not exist (RGT-524).
#
# Checks inline links [text](target) and images ![alt](target) in the files given as
# arguments. External links (http, https, mailto), pure anchors (#section) and targets
# inside fenced code blocks are skipped; "target#anchor" is checked as "target" (file
# existence only, not the anchor). No network. Only bash, awk, grep and sed.
#
# Usage: scripts/check_links.sh FILE.md...
set -euo pipefail

[ "$#" -ge 1 ] || { echo "usage: $0 FILE.md..." >&2; exit 2; }

bad=0
checked=0
for f in "$@"; do
  [ -f "$f" ] || { echo "check_links: no such file: $f" >&2; bad=$((bad + 1)); continue; }
  dir=$(dirname "$f")
  # Drop fenced code blocks, then pull out every (target) that follows a ].
  while IFS= read -r target; do
    target=${target%% *}            # [x](path "title") -> path
    case "$target" in
      http://* | https://* | mailto:* | '#'* | '') continue ;;
    esac
    path=${target%%#*}
    path=${path%%\?*}
    [ -n "$path" ] || continue
    checked=$((checked + 1))
    case "$path" in
      /*) resolved="${CHECK_LINKS_ROOT:-.}$path" ;;
      *)  resolved="$dir/$path" ;;
    esac
    if [ ! -e "$resolved" ]; then
      echo "$f: broken link: $target" >&2
      bad=$((bad + 1))
    fi
  done < <(awk '/^```/ { fence = !fence; next } !fence' "$f" \
             | grep -oE '\]\([^)]+\)' | sed -e 's/^](//' -e 's/)$//' || true)
done

if [ "$bad" -ne 0 ]; then
  echo "check_links: $bad broken link(s) among $checked checked" >&2
  exit 1
fi
echo "check_links: OK ($checked local links in $# file(s))"
