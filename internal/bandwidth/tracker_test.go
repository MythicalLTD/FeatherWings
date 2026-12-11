package bandwidth

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/mythicalltd/featherwings/internal/models"
)

const testUUID = "5b8ad3c2-6d1f-4e4a-9a53-0f4f2d7c1e10"

func openTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "wings.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, db.AutoMigrate(&models.BandwidthDaily{}, &models.BandwidthState{}))
	return db
}

func TestTrackerStoresDailyTotals(t *testing.T) {
	db := openTestDB(t)
	clock := time.Date(2026, 12, 10, 23, 57, 0, 0, time.UTC)
	tr := NewTracker(func() *gorm.DB { return db })
	tr.now = func() time.Time { return clock }

	tr.Observe(testUUID, 100, 10, 30*time.Second) // fresh start: counted in full
	clock = clock.Add(time.Minute)
	tr.Observe(testUUID, 300, 60, 90*time.Second)
	require.NoError(t, tr.Flush())

	clock = clock.Add(2 * time.Minute) // next UTC day
	tr.Observe(testUUID, 1300, 160, 210*time.Second)

	days, err := tr.Daily(testUUID, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	require.Len(t, days, 2, "pending traffic is included before it is flushed")
	assert.Equal(t, Day{Date: "2026-12-10", Counters: Counters{Rx: 300, Tx: 60}}, days[0])
	assert.Equal(t, Day{Date: "2026-12-11", Counters: Counters{Rx: 1000, Tx: 100}}, days[1])

	require.NoError(t, tr.Flush())
	// A second flush with nothing new must not add the same traffic twice.
	require.NoError(t, tr.Flush())
	total, err := tr.Usage(testUUID, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	assert.Equal(t, Counters{Rx: 1300, Tx: 160}, total)

	all, err := tr.AllDaily(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	assert.Equal(t, map[string][]Day{testUUID: {{Date: "2026-12-11", Counters: Counters{Rx: 1000, Tx: 100}}}}, all)
}

func TestTrackerResumesAfterRestartOfWings(t *testing.T) {
	db := openTestDB(t)
	clock := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	first := NewTracker(func() *gorm.DB { return db })
	first.now = func() time.Time { return clock }
	first.Observe(testUUID, 1000, 1000, 10*time.Hour) // long running: baseline only
	require.NoError(t, first.Flush())

	// Wings restarts while the container keeps running.
	clock = clock.Add(5 * time.Minute)
	second := NewTracker(func() *gorm.DB { return db })
	second.now = func() time.Time { return clock }
	second.Observe(testUUID, 1500, 1200, 10*time.Hour+5*time.Minute)

	usage, err := second.Usage(testUUID, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	assert.Equal(t, Counters{Rx: 500, Tx: 200}, usage, "traffic while Wings was down is counted once")
}

func TestTrackerPruneAndForget(t *testing.T) {
	db := openTestDB(t)
	clock := time.Date(2026, 1, 1, 0, 0, 30, 0, time.UTC)
	tr := NewTracker(func() *gorm.DB { return db })
	tr.now = func() time.Time { return clock }
	tr.Observe(testUUID, 10, 10, 10*time.Second)
	require.NoError(t, tr.Flush())

	clock = clock.Add(Retention + 48*time.Hour)
	require.NoError(t, tr.Prune())
	var n int64
	require.NoError(t, db.Model(&models.BandwidthDaily{}).Count(&n).Error)
	assert.Zero(t, n)

	tr.Observe(testUUID, 20, 20, 20*time.Second)
	require.NoError(t, tr.Flush())
	tr.Forget(testUUID)
	require.NoError(t, db.Model(&models.BandwidthState{}).Count(&n).Error)
	assert.Zero(t, n)
}

func TestTrackerWithoutDatabase(t *testing.T) {
	tr := NewTracker(func() *gorm.DB { return nil })
	tr.Observe(testUUID, 10, 20, 10*time.Second)
	require.NoError(t, tr.Flush())
	require.NoError(t, tr.Prune())
	usage, err := tr.Usage(testUUID, time.Now().Add(-time.Hour))
	require.NoError(t, err)
	assert.Equal(t, Counters{Rx: 10, Tx: 20}, usage)
	tr.Forget(testUUID)
}

func TestTrackerContainerStarted(t *testing.T) {
	db := openTestDB(t)
	clock := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tr := NewTracker(func() *gorm.DB { return db })
	tr.now = func() time.Time { return clock }

	tr.Observe(testUUID, 100, 10, 10*time.Second)
	tr.ContainerStarted(testUUID)
	clock = clock.Add(12 * time.Second)
	tr.Observe(testUUID, 150, 20, 3*time.Second)

	u, err := tr.Usage(testUUID, clock)
	require.NoError(t, err)
	assert.Equal(t, Counters{Rx: 250, Tx: 30}, u)
}

func TestTrackerRetriesFailedBaselineLoad(t *testing.T) {
	db := openTestDB(t)
	require.NoError(t, db.Create(&models.BandwidthState{ServerUUID: testUUID, LastRx: 1000, LastTx: 100, ContainerStart: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), UpdatedAt: time.Now()}).Error)
	clock := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	broken := true
	tr := NewTracker(func() *gorm.DB {
		if broken {
			return db.Table("missing_table")
		}
		return db
	})
	tr.now = func() time.Time { return clock }

	// The stored counters cannot be read: the reading is skipped, not measured
	// against an empty baseline.
	tr.Observe(testUUID, 1200, 150, 9*24*time.Hour)
	require.NoError(t, tr.Flush())

	broken = false
	clock = clock.Add(time.Minute)
	tr.Observe(testUUID, 1500, 200, 9*24*time.Hour+time.Minute)
	u, err := tr.Usage(testUUID, clock)
	require.NoError(t, err)
	assert.Equal(t, Counters{Rx: 500, Tx: 100}, u)
}
