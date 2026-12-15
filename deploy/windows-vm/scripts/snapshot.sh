#!/bin/sh
# save:  keep the installed, idle VM's disk as the golden image.
# reset: put the golden image back (run between samples for a clean VM).
# The VM must be stopped; both stop and start it.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
case "${1:-}" in
save)
    docker compose stop x64dbg-vm
    rm -rf golden && cp -a --reflink=auto storage golden
    docker compose start x64dbg-vm ;;
reset)
    [ -d golden ] || { echo "no golden image: run 'snapshot.sh save' first" >&2; exit 1; }
    docker compose stop x64dbg-vm
    rm -rf storage && cp -a --reflink=auto golden storage
    docker compose start x64dbg-vm ;;
*)
    echo "usage: snapshot.sh save|reset" >&2; exit 2 ;;
esac
