#!/bin/sh
# Fails when a workflow uses an action that is not fixed to a full commit SHA
# with a version comment, or when a Dockerfile takes an image without a
# digest. A tag can be moved to other code at any time; a SHA or digest cannot.
#
# The check reads lines, it is no YAML parser. It is therefore strict: every
# line that names the key "uses" must have exactly the one accepted form,
#   uses: owner/name@<40 hex> # vX.Y.Z      or      uses: ./local/path
# Other spellings of the same thing (quoted key, flow style, trailing text)
# are rejected even when they are pinned.
#
# Usage: scripts/check-pins.sh [repository root]
set -eu

root="${1:-.}"
status=0

workflows=$(find "$root/.github/workflows" "$root/.gitea/workflows" -type f \( -iname '*.yml' -o -iname '*.yaml' \) 2>/dev/null | sort)
for file in $workflows; do
  bad=$(grep -nE "(^|[^A-Za-z0-9_-])uses[\"']?[[:space:]]*:" "$file" \
    | grep -vE '^[0-9]+:[[:space:]]*#' \
    | grep -vE '^[0-9]+:[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]+(\./[A-Za-z0-9._/-]+|[A-Za-z0-9._/-]+@[0-9a-f]{40}[[:space:]]+#[[:space:]]+v[0-9]+\.[0-9]+\.[0-9]+)[[:space:]]*$' || true)
  if [ -n "$bad" ]; then
    echo "$file: only 'uses: owner/name@<40 hex> # vX.Y.Z' or 'uses: ./path' is accepted:"
    echo "$bad"
    status=1
  fi
done

dockerfiles=$(find "$root" -maxdepth 1 -type f \( -iname 'Dockerfile' -o -iname 'Dockerfile.*' -o -iname '*.Dockerfile' \) | sort)
for file in $dockerfiles; do
  # A stage name counts only from the line after the one that declares it:
  # "FROM debian AS debian" is an image from a registry, "FROM build" after
  # "... AS build" is not. The same holds for COPY --from= and
  # RUN --mount=...,from=, which also accept the number of an earlier stage.
  bad=$(awk '
    function pinned(image) {
      return image ~ /@sha256:[0-9a-f]+$/ && length(image) - index(image, "@sha256:") - 7 == 64
    }
    /^[[:space:]]*#/ { next }
    tolower($1) == "from" {
      i = 2
      while (i <= NF && $i ~ /^--/) i++
      image = $i
      alias = ""
      if (tolower($(i + 1)) == "as") alias = tolower($(i + 2))
      if (image != "scratch" && !(tolower(image) in stage) && !pinned(image)) print NR ": " $0
      if (alias != "") stage[alias] = 1
      next
    }
    {
      rest = $0
      while (match(rest, /(^|[[:space:],])(--)?from=[^[:space:],]+/)) {
        value = substr(rest, RSTART, RLENGTH)
        sub(/^.*from=/, "", value)
        gsub(/["\047]/, "", value)
        if (value !~ /^[0-9]+$/ && !(tolower(value) in stage) && !pinned(value)) { print NR ": " $0; break }
        rest = substr(rest, RSTART + RLENGTH)
      }
    }' "$file")
  if [ -n "$bad" ]; then
    echo "$file: image without digest (image:tag@sha256:<64 hex>):"
    echo "$bad"
    status=1
  fi
done

exit $status
