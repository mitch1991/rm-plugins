#!/bin/sh
# Removes what one CI job left behind: the build tree and the containers carrying its job label.
# Usage: tools/ci-cleanup.sh <label>   (for example ci.job=123-1-check)
# It filters on a per-job label, so it never touches parallel jobs on the same Docker daemon, and
# it never runs a global prune. Containers are the only Docker resources the jobs create.
set -eu

label="${1:?usage: ci-cleanup.sh <label>}"

# Containers run as the runner user, so these are never root-owned, even after a cancelled job.
rm -rf target .cargo-home

docker ps -aq --filter "label=$label" | xargs -r docker rm -f
