#!/usr/bin/env bash
# Picks the engine the deployed website is built from.
#
#   scripts/site-engine-root.sh <tag> <release-dir> <checkout-dir>
#
# <tag> is the latest final cli-v* tag (empty when there is none) and
# <release-dir> a worktree of it. Tag mode: the release has the site data
# inputs (the examples module) and the scan pipeline (core's scan.ts the site
# scripts call), so the site is built from the released engine. Checkout mode:
# the tag predates them, or there is no tag, so the site is built from
# <checkout-dir> (main) with a warning, until a release carries them.
#
# Appends mode, root and tag to $GITHUB_OUTPUT and the mode to
# $GITHUB_STEP_SUMMARY when those are set; prints the decision on stdout.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <tag> <release-dir> <checkout-dir>" >&2
  exit 2
fi

tag=$1
release=$2
checkout=$3
examples=packages/rules-default/examples/index.ts
scan=packages/core/src/scan.ts

if [ -n "$tag" ] && [ -f "$release/$examples" ] && [ -f "$release/$scan" ]; then
  mode=tag
  root=$release
  summary="Site engine: **tag mode**, built from \`$tag\`."
elif [ -n "$tag" ]; then
  mode=checkout
  root=$checkout
  missing=$examples
  [ -f "$release/$examples" ] && missing=$scan
  echo "::warning::$tag predates the site data inputs (packages/rules-default/examples, packages/core/src/scan.ts); building from the checked-out main until a release carries them"
  summary="Site engine: **checkout mode**, built from the checked-out main: \`$tag\` has no \`$missing\`."
else
  mode=checkout
  root=$checkout
  echo "::warning::no final cli-v* tag found; building from the checked-out main"
  summary="Site engine: **checkout mode**, built from the checked-out main: no final \`cli-v*\` tag."
fi

{
  echo "mode=$mode"
  echo "root=$root"
  echo "tag=$tag"
} >> "${GITHUB_OUTPUT:-/dev/null}"
echo "$summary" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
echo "site engine: $mode mode, root $root${tag:+, latest tag $tag}"
