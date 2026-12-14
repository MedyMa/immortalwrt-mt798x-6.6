BEGIN { FS="/" }
$1 ~ /^feeds/ { FEEDS[$NF]=$0 }
# Prefer the in-tree R4 packages to stale copies injected by older builders.
$1 !~ /^feeds/ {
	if ($NF ~ /^(luci-app-dpdk|r4-dpdk|r4-dpdk-uio)$/ &&
	    $0 == "mtk/applications/" $NF)
		BUILTIN[$NF]=$0
	PKGS[$NF]=$0
}
END {
	for (pkg in BUILTIN) PKGS[pkg]=BUILTIN[pkg]
	# Filter-out OpenWrt packages which have a feeds equivalent
	for (pkg in PKGS)
		if (pkg in FEEDS) {
			print PKGS[pkg] > of
			delete PKGS[pkg]
		}
	n = asort(PKGS)
	for (i=1; i <= n; i++) {
		print PKGS[i]
	}
	n = asort(FEEDS)
	for (i=1; i <= n; i++){
		print FEEDS[i]
	}
}
