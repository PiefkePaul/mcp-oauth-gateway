#!/bin/sh
# Fails when a workflow uses an action that is not fixed to a full commit SHA
# with a version comment, or when the Dockerfile takes a base image without a
# digest. A tag can be moved to other code at any time; a SHA or digest cannot.
#
# Usage: scripts/check-pins.sh [repository root]
set -eu

root="${1:-.}"
status=0

for file in "$root"/.github/workflows/*.yml "$root"/.github/workflows/*.yaml; do
  [ -f "$file" ] || continue
  # Local actions (./path) carry no version and are part of this repository.
  bad=$(grep -nE '^[[:space:]]*(-[[:space:]]+)?uses:' "$file" \
    | grep -vE 'uses:[[:space:]]+\./' \
    | grep -vE 'uses:[[:space:]]+[A-Za-z0-9._/-]+@[0-9a-f]{40}[[:space:]]+#[[:space:]]+v[0-9]+\.[0-9]+\.[0-9]+[[:space:]]*$' || true)
  if [ -n "$bad" ]; then
    echo "$file: action without full commit SHA and version comment (uses: owner/name@<40 hex> # vX.Y.Z):"
    echo "$bad"
    status=1
  fi
done

for file in "$root"/Dockerfile "$root"/Dockerfile.*; do
  [ -f "$file" ] || continue
  # Stage names count only from the line after the one that declares them:
  # "FROM debian AS debian" is an image from a registry, "FROM build" after
  # "... AS build" is not.
  bad=$(awk '
    tolower($1) == "from" {
      i = 2
      while (i <= NF && $i ~ /^--/) i++
      image = $i
      alias = ""
      if (tolower($(i + 1)) == "as") alias = tolower($(i + 2))
      if (image != "scratch" && !(tolower(image) in stage) && image !~ /@sha256:[0-9a-f]+$/) print NR ": " $0
      else if (image ~ /@sha256:/ && length(image) - index(image, "@sha256:") - 7 != 64) print NR ": " $0
      if (alias != "") stage[alias] = 1
    }' "$file")
  if [ -n "$bad" ]; then
    echo "$file: base image without digest (FROM image:tag@sha256:<64 hex>):"
    echo "$bad"
    status=1
  fi
done

exit $status
