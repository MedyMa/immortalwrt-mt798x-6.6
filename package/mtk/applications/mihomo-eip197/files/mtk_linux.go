// SPDX-License-Identifier: GPL-3.0-or-later
// Compiled inside the pinned MetaCubeX TLS modules. No TLS state leaves
// this package. Use only on BPI-R4 arm64 and Linux amd64 test hosts.
package tls

import (
	"encoding/binary"
	"net"
	"syscall"
)

// MTKInstall returns (installed, deferred). A deferred RX still has
// plaintext, ciphertext or control bytes owned by the TLS reader.
func (c *Conn) MTKInstall(rx bool) (bool, bool) {
	tcp, ok := c.NetConn().(*net.TCPConn)
	if !ok || !c.isClient || !c.isHandshakeComplete.Load() || c.vers != VersionTLS13 {
		return false, false
	}
	fd, err := tcp.SyscallConn()
	if err != nil {
		return false, false
	}
	hc, opt, private := &c.out, 1, 0x4d54
	if rx {
		hc, opt, private = &c.in, 2, 0x4d52
	}
	hc.Lock()
	defer hc.Unlock()
	if hc.err != nil || len(hc.trafficSecret) == 0 {
		return false, false
	}
	if rx && (c.input.Len() != 0 || c.rawInput.Len() != 0 || c.hand.Len() != 0) {
		return false, true
	}
	if !rx && (c.closeNotifySent || c.buffering || len(c.sendBuf) != 0) {
		return false, false
	}
	var cipher uint16
	switch c.cipherSuite {
	case TLS_AES_128_GCM_SHA256:
		cipher = 51
	case TLS_AES_256_GCM_SHA384:
		cipher = 52
	default:
		return false, false
	}
	key, iv := cipherSuiteTLS13ByID(c.cipherSuite).trafficKey(hc.trafficSecret)
	// linux/tls.h tls12_crypto_info_aes_gcm_{128,256} with TLS 1.3 version.
	info := make([]byte, 24+len(key))
	binary.LittleEndian.PutUint16(info, VersionTLS13)
	binary.LittleEndian.PutUint16(info[2:], cipher)
	copy(info[4:], iv[4:])
	copy(info[12:], key)
	copy(info[12+len(key):], iv[:4])
	copy(info[16+len(key):], hc.seq[:])
	installed := false
	_ = fd.Control(func(sock uintptr) {
		if rx && syscall.SetsockoptString(int(sock), 6, 31, "tls") != nil {
			return
		}
		const solTLS = 282
		if syscall.SetsockoptInt(int(sock), solTLS, private, 1) != nil {
			return
		}
		installed = syscall.SetsockoptString(int(sock), solTLS, opt, string(info)) == nil
	})
	return installed, false
}

func (c *Conn) MTKTicket(data []byte) bool {
	var t newSessionTicketMsgTLS13
	return t.unmarshal(data)
}
