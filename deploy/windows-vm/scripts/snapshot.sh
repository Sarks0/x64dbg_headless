#!/bin/sh
# save:  keep the installed, idle VM's disk as the golden image.
# reset: put the golden image back (run between samples for a clean VM).
# The VM must be stopped; both stop and start it.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
vm_image=${X64DBG_VM_IMAGE:-docker.io/dockurr/windows@sha256:16fd7c39a3e48bb946d29c59dc6015942e5b900a1fa5d7e5552053bfc48ee2ea}
cd "$here"
case "${1:-}" in
save)
    docker compose stop x64dbg-vm
    docker run --rm --network none --entrypoint /bin/sh -v "$here:/work" "$vm_image" -c \
        'rm -rf /work/golden && cp -a --reflink=auto /work/storage /work/golden'
    docker compose start x64dbg-vm ;;
reset)
    [ -d golden ] || { echo "no golden image: run 'snapshot.sh save' first" >&2; exit 1; }
    docker compose stop x64dbg-vm
    # Docker creates storage/ as root; perform the restore in a root helper so
    # the normal host user can reset without sudo or a pre-owned directory.
    docker run --rm --network none --entrypoint /bin/sh -v "$here:/work" "$vm_image" -c \
        'rm -rf /work/storage && cp -a --reflink=auto /work/golden /work/storage'
    docker compose start x64dbg-vm ;;
*)
    echo "usage: snapshot.sh save|reset" >&2; exit 2 ;;
esac
