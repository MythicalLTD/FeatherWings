package system

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestContextBagContextSince(t *testing.T) {
	cb := NewContextBag(context.Background())
	before := time.Now()

	ctx, ok := cb.ContextSince("user", before)
	require.True(t, ok)

	cb.Cancel("user")
	require.Error(t, ctx.Err())
	_, ok = cb.ContextSince("user", before)
	require.False(t, ok, "access checked before the key was canceled is refused")
	_, ok = cb.ContextSince("other", before)
	require.True(t, ok, "other keys are not affected")

	ctx, ok = cb.ContextSince("user", time.Now().Add(time.Millisecond))
	require.True(t, ok, "access checked again afterwards is accepted")

	cb.CancelAll()
	require.Error(t, ctx.Err())
	_, ok = cb.ContextSince("other", before)
	require.False(t, ok)
}
