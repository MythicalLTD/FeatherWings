package cron

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/internal/database"
	"github.com/mythicalltd/featherwings/internal/models"
)

func TestSharedLimit(t *testing.T) {
	for _, tt := range []struct {
		counts []int64
		max    int64
		want   int64
	}{
		{nil, 10, 10},
		{[]int64{3, 4}, 10, 10},
		{[]int64{50}, 10, 10},
		{[]int64{100, 2, 3}, 25, 20},
		{[]int64{100, 100, 1}, 21, 10},
	} {
		require.Equal(t, tt.want, sharedLimit(tt.counts, tt.max), "%v", tt.counts)
	}
}

func insertFor(t *testing.T, uuid string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		a := &models.Activity{Server: uuid, Event: "server:console.command", IP: validIP}
		require.NoError(t, models.StoreActivity(database.Instance(), a))
	}
}

func countFor(t *testing.T, uuid string) (n int64) {
	t.Helper()
	require.NoError(t, database.Instance().Model(&models.Activity{}).Where("server = ?", uuid).Count(&n).Error)
	return n
}

// The activity of a busy server does not push out that of the others, even if it
// is older.
func TestBusyServerDoesNotEvictOthers(t *testing.T) {
	setupDatabase(t)
	insertFor(t, "quiet", 5)
	insertFor(t, "busy", 60)

	require.NoError(t, pruneActivity(context.Background(), 20))
	require.EqualValues(t, 5, countFor(t, "quiet"))
	require.EqualValues(t, 15, countFor(t, "busy"))
}

// The limit is enforced while storing, also when the Panel cannot be reached.
func TestStoringActivityEnforcesServerLimit(t *testing.T) {
	setupDatabase(t)
	models.ForgetServerActivity(testServerUuid)
	insertMany(t, int(models.MaxStoredActivityPerServer), "server:console.command", nil)
	insertFor(t, "other", 1)
	insertFor(t, testServerUuid, 256)

	require.EqualValues(t, models.MaxStoredActivityPerServer, countFor(t, testServerUuid))
	require.EqualValues(t, 1, countFor(t, "other"))
}
