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
