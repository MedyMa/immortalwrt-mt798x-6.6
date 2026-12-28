// SPDX-License-Identifier: GPL-3.0-or-later
// Package mtkeip manages outbound TLS handoff for MT7988 proxy cores.
package mtkeip

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	TCP = iota
	WS
	GRPC
	Vision
	kinds
)
const (
	goRX = iota
	goTX
	kernelRX
	kernelTX
	directRX
	directTX
	failRX
	failTX
	fields
)
const policy = "/var/run/mtk-mihomo-mode"
const stats = "/var/run/mtk-mihomo-stats"

type counters [kinds][fields]uint64

var page *counters
var once sync.Once

func owned(f *os.File) bool {
	s, err := f.Stat()
	if err != nil || !s.Mode().IsRegular() || s.Mode().Perm()&022 != 0 {
		return false
	}
	st := s.Sys().(*syscall.Stat_t)
	return st.Uid == 0 && st.Nlink == 1
}

func initPage() {
	f, err := os.OpenFile(stats, os.O_CREATE|os.O_RDWR|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	if !owned(f) || unix.Flock(int(f.Fd()), unix.LOCK_EX) != nil {
		return
	}
	const size = kinds * fields * 8
	st, err := f.Stat()
	if err != nil || (st.Size() != size && (st.Size() != 0 || f.Truncate(size) != nil)) {
		return
	}
	b, err := unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err == nil {
		page = (*counters)(unsafe.Pointer(&b[0]))
	}
}

func readMode(kind int) string {
	f, err := os.OpenFile(policy, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "off"
	}
	defer f.Close()
	if !owned(f) {
		return "off"
	}
	b, err := io.ReadAll(io.LimitReader(f, 16))
	if err != nil || len(b) == 0 || b[len(b)-1] != '\n' {
		return "off"
	}
	modes := strings.Split(string(b[:len(b)-1]), " ")
	if len(modes) != 2 {
		return "off"
	}
	for _, m := range modes {
		if m != "off" && m != "rx" && m != "both" {
			return "off"
		}
	}
	if kind == Vision {
		return modes[1]
	}
	return modes[0]
}

type session interface {
	net.Conn
	NetConn() net.Conn
	MTKInstall(bool) (bool, bool)
	MTKTicket([]byte) bool
}

// Stream is installed only after the original handshake and authentication.
// Vision retains the original framing reader/writer until each direction's
// padding has ended. A direct direction never calls the outer TLS methods.
type Stream struct {
	net.Conn
	tls                        session
	tcp                        *net.TCPConn
	raw                        syscall.RawConn
	kind                       int
	setup, reader, writer      sync.Mutex
	rx                         atomic.Bool
	wantRX, wantTX, tx, closed bool
	directR, directW           atomic.Bool
	warm                       int
	control                    []byte
	pending                    []byte
	small                      []byte
	terminal                   error
}

func New(conn net.Conn, kind int) *Stream {
	t, ok := conn.(session)
	if !ok {
		return nil
	}
	tcp, ok := t.NetConn().(*net.TCPConn)
	if !ok {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return nil
	}
	once.Do(initPage)
	mode := readMode(kind)
	s := &Stream{Conn: conn, tls: t, tcp: tcp, raw: raw, kind: kind, wantRX: mode != "off", wantTX: mode == "both" && (kind == TCP || kind == Vision)}
	if kind != Vision && s.wantRX {
		s.startRX()
	}
	return s
}

func Wrap(c net.Conn, kind int) net.Conn {
	if s := New(c, kind); s != nil {
		return s
	}
	return c
}

func (s *Stream) add(field, n int) {
	if page != nil && n > 0 {
		atomic.AddUint64(&page[s.kind][field], uint64(n))
	}
}

func (s *Stream) DirectRead(n int) { s.directR.Store(true); s.add(directRX, n) }
func (s *Stream) DirectWrite()     { s.directW.Store(true) }

func (s *Stream) startRX() {
	s.setup.Lock()
	defer s.setup.Unlock()
	if s.closed {
		return
	}
	installed, wait := s.tls.MTKInstall(true)
	s.wantRX = wait
	if installed {
		s.rx.Store(true)
	} else if !wait {
		s.add(failRX, 1)
	}
}

func (s *Stream) Read(p []byte) (n int, err error) {
	s.reader.Lock()
	defer s.reader.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if s.directR.Load() {
		n, err = s.tcp.Read(p)
		s.add(directRX, n)
		return
	}
	if s.wantRX && (s.kind != Vision || s.warm >= 16384) {
		s.startRX()
	}
	if s.rx.Load() {
		if s.terminal != nil {
			return 0, s.terminal
		}
		n, err = s.readRecord(p)
		s.add(kernelRX, n)
		if err != nil {
			if e, ok := err.(net.Error); !ok || !e.Timeout() {
				s.terminal = err
				if err != io.EOF {
					_ = s.tcp.Close()
				}
			}
		}
		return
	}
	n, err = s.Conn.Read(p)
	if s.warm < 16384 {
		s.warm += n
	}
	s.add(goRX, n)
	return
}

func (s *Stream) Write(p []byte) (n int, err error) {
	s.writer.Lock()
	defer s.writer.Unlock()
	if s.directW.Load() {
		n, err = s.tcp.Write(p)
		s.add(directTX, n)
		return
	}
	// TX can only follow RX, so Go never handles KeyUpdate with kernel TX.
	if s.wantTX && s.rx.Load() && len(p) > 0 {
		s.wantTX = false
		s.setup.Lock()
		if !s.closed {
			s.tx, _ = s.tls.MTKInstall(false)
			if !s.tx {
				s.add(failTX, 1)
			}
		}
		s.setup.Unlock()
	}
	if s.tx {
		n, err = s.tcp.Write(p)
		s.add(kernelTX, n)
		return // A partial kernel write is never replayed in Go.
	}
	n, err = s.Conn.Write(p)
	s.add(goTX, n)
	return
}

// Relay follows Upstream to find CloseWrite. Do not emit an outer alert
// into the direct stream or encrypt twice after TX installation.
func (s *Stream) CloseWrite() error {
	s.writer.Lock()
	defer s.writer.Unlock()
	if s.directW.Load() || s.tx {
		return s.tcp.CloseWrite()
	}
	if cw, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return s.tcp.CloseWrite()
}

func (s *Stream) Close() error {
	s.setup.Lock()
	s.closed = true
	active := s.rx.Load() || s.directW.Load() || s.directR.Load()
	s.setup.Unlock()
	if active {
		return s.tcp.Close()
	}
	return s.Conn.Close()
}

// A stream socket may coalesce records of the same type. Always require
// TLS_GET_RECORD_TYPE. Never deliver alerts or post-handshake bytes as data.
func (s *Stream) recv(p []byte) (int, byte, error) {
	var oob [64]byte
	var n, m, flags int
	var err error
	if e := s.raw.Read(func(fd uintptr) bool {
		for {
			n, m, flags, _, err = unix.Recvmsg(int(fd), p, oob[:], 0)
			if err != unix.EINTR {
				return err != unix.EAGAIN
			}
		}
	}); e != nil {
		return 0, 0, e
	}
	if err != nil {
		return 0, 0, err
	}
	if n == 0 {
		return 0, 0, io.EOF
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) == 0 {
		for msg := oob[:m]; len(msg) > 0; {
			h, data, rest, e := unix.ParseOneSocketControlMessage(msg)
			if e != nil {
				break
			}
			if h.Level == unix.SOL_TLS && h.Type == 2 && len(data) == 1 {
				return n, data[0], nil
			}
			msg = rest
		}
	}
	return 0, 0, syscall.EPROTO
}

func (s *Stream) tickets(b []byte) error {
	s.control = append(s.control, b...)
	for len(s.control) >= 4 {
		msg := s.control
		if msg[0] == 24 {
			return syscall.EOPNOTSUPP
		} // no receive rekey on this target
		size := int(binary.BigEndian.Uint32(msg[:4])&0xffffff) + 4
		if msg[0] != 4 || size > 65540 {
			return syscall.EPROTO
		}
		if len(msg) < size {
			break
		}
		if !s.tls.MTKTicket(msg[:size]) {
			return syscall.EPROTO
		}
		s.control = msg[size:]
	}
	return nil
}

func (s *Stream) readRecord(p []byte) (int, error) {
	if len(s.pending) > 0 {
		n := copy(p, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}
	buf := p
	if len(p) < 16384 {
		if s.small == nil {
			s.small = make([]byte, 16384)
		}
		buf = s.small
	}
	for i := 0; i < 100; i++ {
		n, typ, err := s.recv(buf)
		if err != nil {
			if err == io.EOF && len(s.control) > 0 {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		if typ == 22 {
			if err := s.tickets(buf[:n]); err != nil {
				return 0, err
			}
			continue
		}
		if len(s.control) > 0 {
			return 0, syscall.EPROTO
		}
		if typ == 23 {
			if len(p) >= 16384 {
				return n, nil
			}
			got := copy(p, buf[:n])
			s.pending = buf[got:n]
			return got, nil
		}
		if typ == 21 && n == 2 {
			if buf[1] == 0 {
				return 0, io.EOF
			}
			if buf[1] == 90 {
				continue
			}
		}
		return 0, syscall.EPROTO
	}
	return 0, syscall.EPROTO
}
