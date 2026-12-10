package bandwidth

import (
	"sync"

	"gorm.io/gorm"

	"github.com/mythicalltd/featherwings/internal/database"
)

var (
	globalOnce sync.Once
	global     *Tracker
)

// Default returns the tracker that uses the Wings database. The database must be
// initialized before the tracker is used.
func Default() *Tracker {
	globalOnce.Do(func() {
		global = NewTracker(func() *gorm.DB {
			if !database.IsInitialized() {
				return nil
			}
			return database.Instance()
		})
	})
	return global
}
