package tokens

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gbrlsnchs/jwt/v3"
	"github.com/stretchr/testify/require"
)

// A token is accepted only once.
func TestTokenIsAcceptedOnce(t *testing.T) {
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if getTokenStore().IsValidToken("token-used-at-once") {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, int32(1), accepted.Load())
}

func TestTokenStoreKeepsUsedTokenUntilExpiry(t *testing.T) {
	store := getTokenStore()
	id := t.Name() + "-long"
	exp := jwt.NumericDate(time.Now().Add(3 * time.Hour))

	require.True(t, store.IsValidTokenUntil(id, exp))
	require.False(t, store.IsValidTokenUntil(id, exp))

	_, expires, ok := store.cache.GetWithExpiration(id)
	require.True(t, ok)
	remaining := time.Until(expires)
	require.Greater(t, remaining, 2*time.Hour+50*time.Minute)
	require.Less(t, remaining, 3*time.Hour+2*time.Minute)
}

func TestTokenStoreDefaultTTLWhenNoExpiry(t *testing.T) {
	store := getTokenStore()
	id := t.Name()

	require.True(t, store.IsValidTokenUntil(id, nil))
	require.False(t, store.IsValidToken(id))

	_, expires, ok := store.cache.GetWithExpiration(id)
	require.True(t, ok)
	remaining := time.Until(expires)
	require.Greater(t, remaining, 50*time.Minute)
	require.Less(t, remaining, 61*time.Minute)
}
