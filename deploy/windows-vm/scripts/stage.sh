#!/bin/sh
# Copies a built x64dbg (bin/ with x64/ and x32/) into oem/ and creates the
# serve token. Run before the first start; the token is printed once and kept
# in oem/token.txt (mode 600) for the client's configuration.
# --power-off-on-exit: the VM powers off when serve stops, for compose.reset.yaml.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
poweroff=no
if [ "${1:-}" = "--power-off-on-exit" ]; then poweroff=yes; shift; fi
bin=${1:?usage: stage.sh [--power-off-on-exit] /path/to/x64dbg_headless/bin}
[ -f "$bin/x64/headless.exe" ] || { echo "no x64/headless.exe under $bin" >&2; exit 1; }
rm -rf "$here/oem/x64dbg"
mkdir -p "$here/oem/x64dbg"
for arch in x64 x32; do
    [ -d "$bin/$arch" ] && cp -R "$bin/$arch" "$here/oem/x64dbg/$arch"
done
rm -rf "$here/oem/x64dbg/x64/tests" "$here/oem/x64dbg/x32/tests"
rm -f "$here/oem/power-off-on-exit"
[ "$poweroff" = yes ] && : > "$here/oem/power-off-on-exit"
if [ ! -f "$here/oem/token.txt" ]; then
    umask 077
    od -An -N24 -tx1 /dev/urandom | tr -d ' \n' > "$here/oem/token.txt"
    echo >> "$here/oem/token.txt"
fi
echo "staged $(du -sh "$here/oem/x64dbg" | cut -f1); token: $(cat "$here/oem/token.txt")"
