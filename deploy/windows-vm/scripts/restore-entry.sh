#!/bin/sh
# Entry point for reset mode (compose.reset.yaml): put the golden disk back,
# then start the image as usual. With stage.sh --power-off-on-exit the VM
# powers off when serve stops, the container exits and restarts, and the next
# session gets a clean VM.
set -eu
if [ ! -d /golden ] || [ -z "$(ls -A /golden)" ]; then
    echo "restore-entry: /golden is empty; run 'scripts/snapshot.sh save' first" >&2
    exit 1
fi
find /storage -mindepth 1 -maxdepth 1 -exec rm -rf {} +
cp -a --reflink=auto /golden/. /storage/
# The image's own entry point (docker inspect dockurr/windows); recheck when
# the pinned image changes.
exec /usr/bin/tini -s /run/entry.sh
