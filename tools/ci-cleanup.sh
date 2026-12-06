#!/bin/sh
# Removes what one CI job left behind: the build trees and the containers, images and volumes carrying its label.
# Usage: tools/ci-cleanup.sh <label>   (for example ci.job=123-1-check)
# It filters on a per-job label, so it never touches parallel jobs on the same Docker daemon, and
# it never runs a global prune.
set -eu

label="${1:?usage: ci-cleanup.sh <label>}"

# Containers run as the runner user, so these are never root-owned, even after a cancelled job.
# out/work is the kernel tree of the kmods build, out/cache/sdk-* the installed SDK. The downloads in
# out/cache are kept for the cache action.
rm -rf target .cargo-home out/work out/cache/sdk-*

docker ps -aq --filter "label=$label" | xargs -r docker rm -f
docker image ls -aq --filter "label=$label" | sort -u | xargs -r docker image rm -f
docker volume ls -q --filter "label=$label" | xargs -r docker volume rm -f
