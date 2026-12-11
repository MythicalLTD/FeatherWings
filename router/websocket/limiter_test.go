package websocket

import (
	"sync"
	"testing"

	"github.com/gbrlsnchs/jwt/v3"
	"golang.org/x/time/rate"
)

// Events that share a limiter get the same limiter, also when they ask for it at
// the same time.
func TestLimiterForSharesOneLimiter(t *testing.T) {
	l := NewLimiter()

	got := make([]*rate.Limiter, 32)
	var wg sync.WaitGroup
	for i := range got {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				got[i] = l.For(Event("one"))
			} else {
				got[i] = l.For(Event("two"))
			}
		}(i)
	}
	wg.Wait()

	for i, limiter := range got {
		if limiter != got[0] {
			t.Fatalf("request %d got a different limiter than the first one", i)
		}
	}
	if len(l.limits) != 1 {
		t.Fatalf("expected one limiter for the shared events, got %d", len(l.limits))
	}
}

func TestIsJwtErrorIncludesNotBefore(t *testing.T) {
	if !IsJwtError(jwt.ErrNbfValidation) {
		t.Fatal("expected a not-before validation failure to be a jwt error")
	}
}
