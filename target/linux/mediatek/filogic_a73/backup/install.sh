#!/bin/sh
# Apply only after both feeds have been installed by the R4 builder.
set -eu
src=$(cd "$(dirname "$0")" && pwd)
cgi=feeds/packages/net/cgi-io
grep -qx 'PKG_SOURCE_VERSION:=31cb3c89f02d918d7f17bf62a80c852fc38a1ca1' "$cgi/Makefile" || {
	echo 'Recheck the cgi-io backup patch against the new source' >&2
	exit 1
}
install -Dm644 "$src/901-verify-backup.patch" "$cgi/patches/901-verify-backup.patch"
cd feeds/luci
if ! git apply --reverse --check "$src/restore.patch" 2>/dev/null; then
	git apply --check "$src/restore.patch"
	git apply "$src/restore.patch"
fi
