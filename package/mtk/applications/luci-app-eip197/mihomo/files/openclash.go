// SPDX-License-Identifier: GPL-3.0-or-later
package mtkeip

import "os"

// OpenClash starts the core through its own symlink. Other consumers
// must not share its policy, counters or additional gRPC connection pool.
func OpenClash() bool {
	if len(os.Args) == 0 {
		return false
	}
	switch os.Args[0] {
	case "/etc/openclash/clash", "/etc/openclash/core/clash_meta", "/tmp/etc/openclash/core/clash_meta":
		return true
	}
	return false
}
