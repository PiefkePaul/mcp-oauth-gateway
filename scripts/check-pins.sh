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
  stages=$(grep -iE '^[[:space:]]*FROM[[:space:]]' "$file" | sed -nE 's/.*[[:space:]][Aa][Ss][[:space:]]+([^[:space:]]+)[[:space:]]*$/\1/p')
  bad=$(grep -inE '^[[:space:]]*FROM[[:space:]]' "$file" | while IFS= read -r line; do
    image=$(printf '%s\n' "$line" | sed -E 's/^[0-9]+:[[:space:]]*[Ff][Rr][Oo][Mm][[:space:]]+(--[^[:space:]]+[[:space:]]+)*([^[:space:]]+).*/\2/')
    [ "$image" = "scratch" ] && continue
    # An earlier build stage is not an image from a registry.
    if printf '%s\n' "$stages" | grep -qxF -- "$image"; then continue; fi
    printf '%s\n' "$image" | grep -qE '@sha256:[0-9a-f]{64}$' || printf '%s\n' "$line"
  done)
  if [ -n "$bad" ]; then
    echo "$file: base image without digest (FROM image:tag@sha256:<64 hex>):"
    echo "$bad"
    status=1
  fi
done

exit $status
