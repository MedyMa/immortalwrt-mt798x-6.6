// SPDX-License-Identifier: GPL-3.0-or-later
package mtkeip

import (
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
)

type testSession struct {
	net.Conn
	attempts, writes int
}

func (c *testSession) NetConn() net.Conn          { return c.Conn }
func (c *testSession) MTKTicket(data []byte) bool { return len(data) == 5 && data[4] == 1 }
func (c *testSession) MTKInstall(rx bool) (bool, bool) {
	c.attempts++
	return false, c.attempts == 1 && rx
}
func (c *testSession) Read(p []byte) (int, error)  { return copy(p, []byte{1}), nil }
func (c *testSession) Write(p []byte) (int, error) { c.writes++; return len(p), nil }

func TestBoundary(t *testing.T) {
	c := new(testSession)
	s := &Stream{Conn: c, tls: c, wantRX: true, wantTX: true, kind: Vision, warm: 16383}
	for _, want := range []int{0, 1, 2, 2} {
		if n, err := s.Read(make([]byte, 1)); n != 1 || err != nil || c.attempts != want {
			t.Fatal(n, err, c.attempts, want)
		}
		if n, err := s.Write([]byte{2}); n != 1 || err != nil || c.attempts != want {
			t.Fatal("tx before rx", n, err, c.attempts)
		}
	}
	if c.writes != 4 {
		t.Fatal("unexpected replay")
	}
}

func TestPostHandshake(t *testing.T) {
	s := &Stream{tls: new(testSession)}
	if s.tickets([]byte{4, 0}) != nil || len(s.control) != 2 {
		t.Fatal("split header")
	}
	if s.tickets([]byte{0, 1, 1, 4, 0, 0, 1, 1}) != nil || len(s.control) != 0 {
		t.Fatal("ticket reassembly")
	}
	if !errors.Is(s.tickets([]byte{24, 0, 0, 1, 0}), syscall.EOPNOTSUPP) {
		t.Fatal("unsupported key update")
	}
	for _, b := range [][]byte{{4, 1, 0, 1}, {4, 0, 0, 1, 2}, {1, 0, 0, 0}} {
		s.control = nil
		if !errors.Is(s.tickets(b), syscall.EPROTO) {
			t.Fatal("invalid control message")
		}
	}
}

func TestNoReplay(t *testing.T) {
	c := new(testSession)
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	raw, err := net.DialTCP("tcp4", nil, tcp.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := tcp.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	s := &Stream{Conn: c, tls: c, tcp: raw, tx: true}
	s.rx.Store(true)
	raw.Close()
	if _, err := s.Write([]byte("payload")); err == nil || c.writes != 0 {
		t.Fatal("replayed kernel write")
	}
	s.terminal = io.EOF
	if _, err := s.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("lost terminal read")
	}
}
