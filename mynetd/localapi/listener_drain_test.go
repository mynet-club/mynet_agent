package localapi

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

// Pause the first read after Accept until Drain closes the listening socket.
// This forces the exact handoff boundary without relying on scheduler timing.
type handoffListener struct {
	net.Listener
	reading chan struct{}
	stopped chan struct{}
	once    sync.Once
}

func (l *handoffListener) Close() error {
	l.once.Do(func() { close(l.stopped) })
	return l.Listener.Close()
}

func (l *handoffListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &handoffConn{Conn: c, l: l}, nil
}

type handoffConn struct {
	net.Conn
	l    *handoffListener
	once sync.Once
}

func (c *handoffConn) Read(b []byte) (int, error) {
	c.once.Do(func() {
		close(c.l.reading)
		<-c.l.stopped
	})
	return c.Conn.Read(b)
}

func startDrainTest(t *testing.T) (*Server, net.Conn) {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &handoffListener{Listener: tcp, reading: make(chan struct{}), stopped: make(chan struct{})}
	s := NewServer(Config{Listen: tcp.Addr().String()})
	if err := s.ServeListener(l); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	c, err := net.DialTimeout("tcp", s.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-l.reading:
	case <-time.After(time.Second):
		t.Fatal("server did not accept connection")
	}
	return s, c
}

func TestDrainFinishesAcceptedRequest(t *testing.T) {
	s, c := startDrainTest(t)
	if _, err := fmt.Fprintf(c, "GET /api/v1/status HTTP/1.1\r\nHost: %s\r\n\r\n", s.Addr()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if err := s.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || len(body) == 0 {
		t.Fatalf("status=%d len=%d err=%v", resp.StatusCode, len(body), err)
	}
}

func TestDrainBoundsSilentClient(t *testing.T) {
	s, c := startDrainTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := s.Drain(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Drain: %v", err)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("client read after drain: %v", err)
	}
}
