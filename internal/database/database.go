package database

import (
	"path/filepath"
	"time"

	"emperror.dev/errors"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/internal/models"
	"github.com/mythicalltd/featherwings/system"
)

var (
	o  system.AtomicBool
	db *gorm.DB
)

// Initialize configures the local SQLite database for Wings and ensures that the models have
// been fully migrated.
func Initialize() error {
	if !o.SwapIf(true) {
		panic("database: attempt to initialize more than once during application lifecycle")
	}
	p := filepath.Join(config.Get().System.RootDirectory, "wings.db")
	// Set in the DSN so they apply to every connection, also the ones opened after
	// SetConnMaxLifetime closed an earlier one. With a write-ahead log a crash or
	// power loss cannot corrupt the database.
	dsn := p + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	instance, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return errors.Wrap(err, "database: could not open database file")
	}
	db = instance
	if sql, err := db.DB(); err != nil {
		return errors.WithStack(err)
	} else {
		sql.SetMaxOpenConns(1)
		sql.SetConnMaxLifetime(time.Hour)
	}
	if err := db.AutoMigrate(
		&models.Activity{},
		&models.Module{},
		&models.FirewallRule{},
		&models.BandwidthDaily{},
		&models.BandwidthState{},
	); err != nil {
		return errors.WithStack(err)
	}
	return nil
}

// IsInitialized reports whether Initialize has opened the database.
func IsInitialized() bool {
	return db != nil
}

// Instance returns the gorm database instance that was configured when the application was
// booted.
func Instance() *gorm.DB {
	if db == nil {
		panic("database: attempt to access instance before initialized")
	}
	return db
}
