package alwaysmotd

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// serve runs handleConnection on one end of a pipe and returns the other end
// and a channel that is closed when the handler returned.
func serve(t *testing.T, s *MotdServer) (net.Conn, <-chan struct{}) {
	t.Helper()
	client, srv := net.Pipe()
	done := make(chan struct{})
	s.wg.Add(1)
	go func() {
		defer close(done)
		s.handleConnection(srv)
	}()
	t.Cleanup(func() { _ = client.Close() })
	return client, done
}

func waitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("connection was not closed")
	}
}

func newTestMotdServer() *MotdServer {
	return NewMotdServer(0, &StateConfig{Version: "1.21", Description: "offline"}, &JavaConfig{}, "")
}

func TestJavaMotdClosesConnectionOnNegativePacketLength(t *testing.T) {
	client, done := serve(t, newTestMotdServer())
	// A VarInt of -1 followed by a few bytes.
	go func() { _, _ = client.Write([]byte{0xff, 0xff, 0xff, 0xff, 0x0f, 0x00, 0x00}) }()
	waitDone(t, done)
}

func TestJavaMotdClosesConnectionOnOversizedPacket(t *testing.T) {
	client, done := serve(t, newTestMotdServer())
	go func() {
		_, _ = client.Write(writeVarInt(javaMaxPacketLength + 1))
		// Keep sending data; it must not be buffered.
		chunk := make([]byte, 4096)
		for i := 0; i < 1024; i++ {
			if _, err := client.Write(chunk); err != nil {
				return
			}
		}
	}()
	waitDone(t, done)
}

func TestJavaMotdClosesConnectionOnInvalidVarInt(t *testing.T) {
	client, done := serve(t, newTestMotdServer())
	go func() { _, _ = client.Write([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) }()
	waitDone(t, done)
}

func TestJavaMotdClosesIdleConnection(t *testing.T) {
	prev := javaReadTimeout
	javaReadTimeout = 100 * time.Millisecond
	t.Cleanup(func() { javaReadTimeout = prev })

	_, done := serve(t, newTestMotdServer())
	waitDone(t, done)
}

func TestJavaMotdLimitsConcurrentConnections(t *testing.T) {
	s := newTestMotdServer()
	for i := 0; i < javaMaxConnections; i++ {
		if !s.acquireSlot() {
			t.Fatalf("slot %d was refused", i)
		}
	}
	_, done := serve(t, s)
	waitDone(t, done)
	s.releaseSlot()
	if !s.acquireSlot() {
		t.Fatal("a released slot was not reusable")
	}
}

func TestJavaMotdAnswersStatusRequest(t *testing.T) {
	client, done := serve(t, newTestMotdServer())

	handshake := createPacket(0x00, append(append(append(writeVarInt(767), writeString("localhost")...), 0x63, 0xdd), 0x01))
	status := createPacket(0x00, nil)
	go func() { _, _ = client.Write(append(handshake, status...)) }()

	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadAtLeast(client, header, 3); err != nil {
		t.Fatalf("no status response: %v", err)
	}
	length, n, ok := readVarInt(header, 0)
	if !ok || length <= 0 {
		t.Fatalf("invalid status response length %d", length)
	}
	rest := make([]byte, int(length)-(len(header)-n))
	if _, err := io.ReadFull(client, rest); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rest, []byte(`"offline"`)) {
		t.Fatalf("status response does not contain the description: %q", rest)
	}
	_ = client.Close()
	waitDone(t, done)
}
