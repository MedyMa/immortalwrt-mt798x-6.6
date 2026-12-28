#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run in the full sing-box build directory. Keep the shared Go cache pristine.
set -eu
module=github.com/sagernet/sing-vmess
version=$(awk -v m="$module" '$1 == m { print $2 }' go.mod)
case "$version" in
    v0.2.9-0.20261130040717-f97239c0f17e) digest=2e3dd96b5f521b16692a175c4d994c2b0aae700a7a21758d21a2c434132cc014 ;;
    v0.2.9-0.20261222105445-389585b06e6f) digest=23be20aa7692b7a7949f3c5c56208fad9acdbf8baf080dc0a872232cc7f20c49 ;;
    *) echo "Unsupported sing-vmess version" >&2; exit 1 ;;
esac
grep -Fqx "$(printf '\t%s %s' "$module" "$version")" go.mod
# On repeated builds use the same pinned, verified source.
if grep -Fqx "replace $module => ./.mtk-vmess" go.mod; then
	go mod edit -dropreplace="$module"
fi
go mod download "$module"
src="$GOMODCACHE/$module@$version"
echo "$digest  $src/vless/vision.go" | sha256sum -c -
mkdir -p .mtk-vmess
cp -R "$src/." .mtk-vmess/
chmod -R u+w .mtk-vmess
patch -p1 -F0 -f -d .mtk-vmess < "$1"
go mod edit -replace="$module=./.mtk-vmess"
