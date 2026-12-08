package system

import (
	"sync"
	"testing"
	"time"
)

// A full sink whose consumer keeps draining must never leave Push, or a
// following Off, blocked.
func TestSinkPoolPushWithDrainingConsumerDoesNotBlock(t *testing.T) {
	pool := &SinkPool{}
	c := make(chan []byte, 1)
	pool.On(c)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			case <-c:
			}
		}
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20000; i++ {
			pool.Push([]byte("line"))
		}
		pool.Off(c)
	}()

	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Push or Off stayed blocked while the sink was being drained")
	}
	close(stop)
	wg.Wait()
}

// When a full sink is not drained, Push drops the oldest message and keeps the newest.
func TestSinkPoolPushDropsOldestWhenFull(t *testing.T) {
	pool := &SinkPool{}
	c := make(chan []byte, 2)
	pool.On(c)
	c <- []byte("one")
	c <- []byte("two")

	pool.Push([]byte("three"))

	if got := string(<-c); got != "two" {
		t.Fatalf("expected oldest message to be dropped, first message is %q", got)
	}
	if got := string(<-c); got != "three" {
		t.Fatalf("expected newest message at the end, got %q", got)
	}
}
