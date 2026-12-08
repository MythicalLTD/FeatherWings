package tokens

import (
	"testing"
	"time"

	"github.com/gbrlsnchs/jwt/v3"
	"github.com/stretchr/testify/require"
)

func TestTransferPayloadDenylistedBeforeBoot(t *testing.T) {
	original := wingsBootTime
	boot := time.Now()
	wingsBootTime = boot
	t.Cleanup(func() { wingsBootTime = original })

	var p TransferPayload
	p.IssuedAt = jwt.NumericDate(boot.Add(-time.Second))
	require.True(t, p.Denylisted())

	p.IssuedAt = jwt.NumericDate(boot.Add(time.Second))
	require.False(t, p.Denylisted())

	p.IssuedAt = nil
	require.False(t, p.Denylisted())
}

func TestTransferPayloadDenylistedSameSecondAsBoot(t *testing.T) {
	original := wingsBootTime
	boot := time.Date(2026, 12, 1, 12, 0, 0, 500_000_000, time.UTC)
	wingsBootTime = boot
	t.Cleanup(func() { wingsBootTime = original })

	var p TransferPayload
	// Issued later in the same second: JWT stores whole seconds (12:00:00).
	p.IssuedAt = jwt.NumericDate(boot.Add(250 * time.Millisecond))
	require.False(t, p.Denylisted())

	p.IssuedAt = jwt.NumericDate(boot.Add(-time.Second))
	require.True(t, p.Denylisted())
}
