#!/bin/sh
# Copies a built x64dbg (bin/ with x64/ and x32/) into oem/ and creates the
# serve token. Run before the first start; the token is printed once and kept
# in oem/token.txt (mode 600) for the gateway's configuration.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
bin=${1:?usage: stage.sh /path/to/x64dbg_headless/bin}
[ -f "$bin/x64/headless.exe" ] || { echo "no x64/headless.exe under $bin" >&2; exit 1; }
rm -rf "$here/oem/x64dbg"
mkdir -p "$here/oem/x64dbg"
for arch in x64 x32; do
    [ -d "$bin/$arch" ] && cp -R "$bin/$arch" "$here/oem/x64dbg/$arch"
done
rm -rf "$here/oem/x64dbg/x64/tests" "$here/oem/x64dbg/x32/tests"
if [ ! -f "$here/oem/token.txt" ]; then
    umask 077
    od -An -N24 -tx1 /dev/urandom | tr -d ' \n' > "$here/oem/token.txt"
    echo >> "$here/oem/token.txt"
fi
echo "staged $(du -sh "$here/oem/x64dbg" | cut -f1); token: $(cat "$here/oem/token.txt")"
