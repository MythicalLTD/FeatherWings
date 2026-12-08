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

func TestJavaMotdStopsAtTheEndOfTheConnectionLifetime(t *testing.T) {
	prev := javaConnectionLifetime
	javaConnectionLifetime = 100 * time.Millisecond
	t.Cleanup(func() { javaConnectionLifetime = prev })

	s := NewMotdServer(0, &StateConfig{Version: "1.21", Description: "offline"}, &JavaConfig{StatusResponseDelay: 200}, "")
	client, done := serve(t, s)

	handshake := createPacket(0x00, append(append(append(writeVarInt(767), writeString("localhost")...), 0x63, 0xdd), 0x01))
	data := append([]byte{}, handshake...)
	for i := 0; i < 64; i++ {
		data = append(data, createPacket(0x00, nil)...)
	}
	go func() { _, _ = client.Write(data) }()

	received := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(client)
		received <- b
	}()

	start := time.Now()
	waitDone(t, done)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("connection stayed open for %s", d)
	}
	_ = client.Close()
	// At most one status response is sent on a connection.
	b := <-received
	if len(b) > 0 {
		length, n, ok := readVarInt(b, 0)
		if !ok || len(b) != n+int(length) {
			t.Fatalf("expected at most one status response, got %d bytes", len(b))
		}
	}
}

func TestJavaMotdSendsOneStatusResponsePerConnection(t *testing.T) {
	client, done := serve(t, newTestMotdServer())

	handshake := createPacket(0x00, append(append(append(writeVarInt(767), writeString("localhost")...), 0x63, 0xdd), 0x01))
	data := append([]byte{}, handshake...)
	for i := 0; i < 8; i++ {
		data = append(data, createPacket(0x00, nil)...)
	}
	ping := createPacket(0x01, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	data = append(data, ping...)
	go func() { _, _ = client.Write(data) }()

	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(client)
	waitDone(t, done)

	packets := 0
	for len(b) > 0 {
		length, n, ok := readVarInt(b, 0)
		if !ok || len(b) < n+int(length) {
			t.Fatalf("truncated response")
		}
		b = b[n+int(length):]
		packets++
	}
	// One status response and the ping answer.
	if packets != 2 {
		t.Fatalf("expected 2 packets, got %d", packets)
	}
}
