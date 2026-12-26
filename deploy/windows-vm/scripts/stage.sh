#!/bin/sh
# Copies a built x64dbg (bin/ with x64/ and x32/) into oem/ and creates the
# serve token kept in oem/token.txt (mode 600). Run before the first start.
# --power-off-on-exit: the VM powers off when serve stops, for compose.reset.yaml.
# --print-token: also print the token to stdout; otherwise read oem/token.txt.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
poweroff=no
print_token=no
while [ "$#" -gt 0 ]; do
    case "$1" in
        --power-off-on-exit) poweroff=yes; shift ;;
        --print-token) print_token=yes; shift ;;
        --) shift; break ;;
        *) break ;;
    esac
done
bin=${1:?usage: stage.sh [--power-off-on-exit] [--print-token] /path/to/x64dbg_headless/bin}
for arch in x64 x32; do
    [ -f "$bin/$arch/headless.exe" ] || { echo "no $arch/headless.exe under $bin" >&2; exit 1; }
done
rm -rf "$here/oem/x64dbg"
mkdir -p "$here/oem/x64dbg"
for arch in x64 x32; do
    cp -R "$bin/$arch" "$here/oem/x64dbg/$arch"
done
rm -rf "$here/oem/x64dbg/x64/tests" "$here/oem/x64dbg/x32/tests"
rm -f "$here/oem/power-off-on-exit"
[ "$poweroff" = yes ] && : > "$here/oem/power-off-on-exit"
if [ ! -f "$here/oem/token.txt" ]; then
    umask 077
    od -An -N24 -tx1 /dev/urandom | tr -d ' \n' > "$here/oem/token.txt"
    echo >> "$here/oem/token.txt"
fi
chmod 600 "$here/oem/token.txt"
if [ "$print_token" = yes ]; then
    echo "staged $(du -sh "$here/oem/x64dbg" | cut -f1); token: $(cat "$here/oem/token.txt")"
else
    echo "staged $(du -sh "$here/oem/x64dbg" | cut -f1); token file: $here/oem/token.txt (mode 600; use --print-token to print it)"
fi
