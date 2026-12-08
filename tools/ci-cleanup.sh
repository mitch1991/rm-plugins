#!/bin/sh
# Removes what one CI job left behind: the build trees and the containers, images and volumes carrying its label.
# Usage: tools/ci-cleanup.sh <label>   (for example ci.job=123-1-check)
# It filters on the label, so it never touches parallel jobs on the same Docker daemon, and it never runs a global
# prune. Every removal is best-effort: a failure is reported but does not skip the later removals or fail the job.
set -u

label="${1:?usage: ci-cleanup.sh <label>}"

# Containers run as the runner user, so these are never root-owned, even after a cancelled job.
# out/work is the kernel tree of the kmods build, out/xovi-work the rm-vpn.so build tree, out/cache/sdk-* the
# installed SDK. The downloads in out/cache are kept for the cache action.
rm -rf target .cargo-home out/work out/xovi-work out/cache/sdk-* || echo "ci-cleanup: could not remove build trees" >&2

# Containers first: an image cannot be removed while a container uses it.
docker ps -aq --filter "label=$label" | xargs -r docker rm -f || echo "ci-cleanup: container removal failed" >&2
docker image ls -aq --filter "label=$label" | sort -u | xargs -r docker image rm -f || echo "ci-cleanup: image removal failed" >&2
docker volume ls -q --filter "label=$label" | xargs -r docker volume rm -f || echo "ci-cleanup: volume removal failed" >&2
exit 0
