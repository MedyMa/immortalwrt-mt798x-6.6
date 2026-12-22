#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run in the full sing-box build directory. Keep the shared Go cache pristine.
set -eu
module=github.com/sagernet/sing-vmess
version=v0.2.9-0.20261130040717-f97239c0f17e
grep -Fqx "$(printf '\t%s %s' "$module" "$version")" go.mod
# On repeated builds use the same pinned, verified source.
if grep -Fqx "replace $module => ./.mtk-vmess" go.mod; then
	go mod edit -dropreplace="$module"
fi
go mod download "$module"
src="$GOMODCACHE/$module@$version"
echo "2e3dd96b5f521b16692a175c4d994c2b0aae700a7a21758d21a2c434132cc014  $src/vless/vision.go" | sha256sum -c -
mkdir -p .mtk-vmess
cp -R "$src/." .mtk-vmess/
chmod -R u+w .mtk-vmess
patch -p1 -F0 -f -d .mtk-vmess < "$1"
go mod edit -replace="$module=./.mtk-vmess"
