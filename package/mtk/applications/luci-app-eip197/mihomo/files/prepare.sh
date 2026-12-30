#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Invoked in PKG_BUILD_DIR. Do not modify the shared Go module cache.
set -eu
mkdir -p common/mtkeip
cp "$(dirname "$1")"/stream_linux*.go "$(dirname "$1")"/openclash.go common/mtkeip/
for spec in tls@v0.1.9 utls@v1.9.0-alpha.1; do
	name=$(echo "$spec" | cut -d@ -f1)
	version=$(echo "$spec" | cut -d@ -f2)
	module=github.com/metacubex/$name
	dst=./.mtk-$name
	grep -Fqx "$(printf '\t%s %s' "$module" "$version")" go.mod
	if grep -Fqx "replace $module => $dst" go.mod; then
		go mod edit -dropreplace="$module"
	fi
	go mod download "$module"
	mkdir -p "$dst"
	cp -R "$GOMODCACHE/$module@$version/." "$dst/"
	chmod -R u+w "$dst"
	cp "$1" "$dst/mtk_linux.go"
	go mod edit -replace="$module=$dst"
done
