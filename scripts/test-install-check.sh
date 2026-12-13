#!/usr/bin/env bash
# test-install-check.sh: the drift guards of scripts/install-check.sh (RGT-532), against a
# doc that has been edited and a stand-in dist directory. Needs python3 (the script serves dist).
#
# Usage: scripts/test-install-check.sh
# shellcheck disable=SC2001,SC2016  # sed for indenting output; $ in sed expressions is literal
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
CHECK=$ROOT/scripts/install-check.sh
DOC=$ROOT/docs/getting-started/installation.md
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
pass=0
failed=0

# A dist directory with the right file names and a checksums.txt that lists them. The files are
# not real archives: the guards under test fire before anything is unpacked.
mkdir "$T/dist"
for a in rgt-vault-go_Linux_x86_64.tar.gz rgt-vault-go_Linux_arm64.tar.gz rgt-vault-go_Darwin_x86_64.tar.gz \
         rgt-vault-go_Darwin_arm64.tar.gz rgt-vault-go_Windows_x86_64.zip rgt-vault-go_Windows_arm64.zip; do
  echo "not an archive" >"$T/dist/$a"; echo "{}" >"$T/dist/$a.sbom.json"
done
(cd "$T/dist" && sha256sum -- *.tar.gz *.zip *.sbom.json >checksums.txt)

# case NAME PATTERN SED-EXPRESSION: edit the doc with the sed expression, run the check; it must fail with /PATTERN/.
case_fails() {
  local name=$1 pat=$2 expr=$3 out
  sed -E "$expr" "$DOC" >"$T/doc.md"
  if cmp -s "$DOC" "$T/doc.md"; then failed=$((failed + 1)); echo "FAIL  $name (the sed expression changed nothing)"; return; fi
  if out=$(INSTALL_DOC=$T/doc.md "$CHECK" --dist "$T/dist" --skip-go 2>&1); then
    failed=$((failed + 1)); echo "FAIL  $name (the check passed)"; echo "$out" | sed 's/^/        /'
  elif grep -q -E -- "$pat" <<<"$out"; then pass=$((pass + 1)); echo "ok    $name"
  else failed=$((failed + 1)); echo "FAIL  $name (failed, but not with /$pat/)"; echo "$out" | sed 's/^/        /'; fi
}

case_fails "INSTALL_DIR line reworded (prefix mid-line)" "no line starting with 'INSTALL_DIR='" 's/^INSTALL_DIR=/export INSTALL_DIR=/'
case_fails "BASE line indented" "no line starting with 'BASE='" 's/^BASE=/  BASE=/'
case_fails "the doc mentions releases/latest" "releases/latest" 's|^(INSTALL_DIR=.*)$|\1\n# https://github.com/x/y/releases/latest/download/z|'
case_fails "go install pins another version" "does not pin @v0.4.0" 's#(go/cmd/rgt-vault)@v0\.4\.0#\1@v0.4.1#'
case_fails "PowerShell pins another version" "PowerShell block does not pin" 's#^\$Version = "0\.4\.0"#$Version = "0.4.1"#'

echo
echo "install-check guard tests: ${pass} passed, ${failed} failed"
[ "$failed" -eq 0 ]
