#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run in the extracted Xray source. Never write to GOROOT or GOMODCACHE.
set -eu
shared=$1
case "$(go env GOVERSION)" in go1.27.5) ;; *) echo "Xray EIP-197 requires audited Go 1.27.5" >&2; exit 1;; esac
module=github.com/refraction-networking/utls
version=v1.8.3-0.20261108164504-a13c59ffe98b
grep -Fqx "$(printf '\t%s %s' "$module" "$version")" go.mod
grep -Fqx "$module $version h1:Mi/DuaTxHeNIQ9g1ylZicAqa6Cb9wkHRiNtQH9uZ7Ts=" go.sum
go mod edit -dropreplace="$module"
go mod download "$module"
mkdir -p .mtk-utls common/mtkeip
cp -R "$GOMODCACHE/$module@$version/." .mtk-utls/
chmod -R u+w .mtk-utls
cp "$shared/mtk_linux.go" .mtk-utls/
go mod edit -replace="$module=./.mtk-utls"
for f in "$shared"/stream_linux*.go; do
	sed 's/mtk-mihomo-/mtk-xray-/g' "$f" > "common/mtkeip/${f##*/}"
done
python3 - "$(go env GOROOT)" "$shared" <<'PY'
import json, os, sys
path = os.path.join(sys.argv[1], "src/crypto/tls/mtk_linux.go")
with open("mtk-overlay.json", "w") as f:
    json.dump({"Replace": {path: os.path.abspath(sys.argv[2]+"/mtk_linux.go")}}, f)
PY
