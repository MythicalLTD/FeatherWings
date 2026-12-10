package bandwidth

import (
	"context"
	"sort"
	"sync"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"gorm.io/gorm"

	"github.com/mythicalltd/featherwings/internal/models"
)

// Retention is how long daily rows are kept on the node. The Panel keeps its own
// copy, so this only has to cover a full month quota and some Panel downtime.
const Retention = 100 * 24 * time.Hour

// FlushInterval is how often pending traffic is written to the database.
const FlushInterval = 30 * time.Second

// Day is the traffic of one server on one UTC day.
type Day struct {
	Date string `json:"date"`
	Counters
}

type serverState struct {
	loaded  bool
	base    baseline
	dirty   bool
	pending map[string]Counters
}

// Tracker turns cumulative container counters into daily totals and stores them.
type Tracker struct {
	mu      sync.Mutex
	db      func() *gorm.DB
	now     func() time.Time
	servers map[string]*serverState
}

// NewTracker returns a tracker that stores its data through db. When db returns
// nil (database not open yet) traffic is kept in memory only.
func NewTracker(db func() *gorm.DB) *Tracker {
	return &Tracker{db: db, now: time.Now, servers: make(map[string]*serverState)}
}

func (t *Tracker) state(uuid string) *serverState {
	st, ok := t.servers[uuid]
	if !ok {
		st = &serverState{pending: make(map[string]Counters)}
		t.servers[uuid] = st
	}
	if !st.loaded {
		db := t.db()
		if db == nil {
			return st
		}
		st.loaded = true
		var row models.BandwidthState
		err := db.Where("server_uuid = ?", uuid).Limit(1).Find(&row).Error
		if err != nil {
			log.WithFields(log.Fields{"server": uuid, "error": err}).Warn("bandwidth: could not load the last network counters")
		} else if row.ServerUUID != "" {
			st.base = baseline{rx: uint64(row.LastRx), tx: uint64(row.LastTx), start: row.ContainerStart, ok: true}
		}
	}
	return st
}

// Observe records a reading of a server's cumulative network counters.
func (t *Tracker) Observe(uuid string, rx, tx uint64, uptime time.Duration) {
	if uuid == "" {
		return
	}
	now := t.now().UTC()
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.state(uuid)
	d, next := delta(st.base, Sample{Rx: rx, Tx: tx, Uptime: uptime, At: now})
	st.base = next
	st.dirty = true
	if d.Rx == 0 && d.Tx == 0 {
		return
	}
	day := now.Format(DayFormat)
	st.pending[day] = st.pending[day].Add(d)
}

// Flush writes the pending traffic and the last counters to the database. Traffic
// that could not be written stays pending for the next flush.
func (t *Tracker) Flush() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	db := t.db()
	if db == nil {
		return nil
	}
	now := t.now().UTC()
	var firstErr error
	for uuid, st := range t.servers {
		if !st.dirty && len(st.pending) == 0 {
			continue
		}
		err := db.Transaction(func(tx *gorm.DB) error {
			for day, c := range st.pending {
				if err := tx.Exec(
					`INSERT INTO bandwidth_daily (server_uuid, day, rx_bytes, tx_bytes, updated_at) VALUES (?, ?, ?, ?, ?)
					ON CONFLICT(server_uuid, day) DO UPDATE SET rx_bytes = rx_bytes + excluded.rx_bytes, tx_bytes = tx_bytes + excluded.tx_bytes, updated_at = excluded.updated_at`,
					uuid, day, int64(c.Rx), int64(c.Tx), now,
				).Error; err != nil {
					return err
				}
			}
			if !st.base.ok {
				return nil
			}
			return tx.Exec(
				`INSERT INTO bandwidth_state (server_uuid, last_rx, last_tx, container_start, updated_at) VALUES (?, ?, ?, ?, ?)
				ON CONFLICT(server_uuid) DO UPDATE SET last_rx = excluded.last_rx, last_tx = excluded.last_tx, container_start = excluded.container_start, updated_at = excluded.updated_at`,
				uuid, int64(st.base.rx), int64(st.base.tx), st.base.start, now,
			).Error
		})
		if err != nil {
			if firstErr == nil {
				firstErr = errors.Wrap(err, "bandwidth: failed to store traffic")
			}
			continue
		}
		st.pending = make(map[string]Counters)
		st.dirty = false
	}
	return firstErr
}

// Daily returns the stored and pending traffic per day for one server, from the
// given day on, oldest first. Days without traffic are left out.
func (t *Tracker) Daily(uuid string, from time.Time) ([]Day, error) {
	all, err := t.daily(&uuid, from)
	if err != nil {
		return nil, err
	}
	return all[uuid], nil
}

// AllDaily returns the traffic per day for every server that has any, from the
// given day on.
func (t *Tracker) AllDaily(from time.Time) (map[string][]Day, error) {
	return t.daily(nil, from)
}

func (t *Tracker) daily(uuid *string, from time.Time) (map[string][]Day, error) {
	fromDay := from.UTC().Format(DayFormat)
	var rows []models.BandwidthDaily
	if db := t.db(); db != nil {
		q := db.Model(&models.BandwidthDaily{}).Where("day >= ?", fromDay)
		if uuid != nil {
			q = q.Where("server_uuid = ?", *uuid)
		}
		if err := q.Find(&rows).Error; err != nil {
			return nil, errors.Wrap(err, "bandwidth: failed to read traffic")
		}
	}

	totals := make(map[string]map[string]Counters)
	add := func(server, day string, c Counters) {
		if totals[server] == nil {
			totals[server] = make(map[string]Counters)
		}
		totals[server][day] = totals[server][day].Add(c)
	}
	for _, r := range rows {
		add(r.ServerUUID, r.Day, Counters{Rx: uint64(max(r.RxBytes, 0)), Tx: uint64(max(r.TxBytes, 0))})
	}

	t.mu.Lock()
	for server, st := range t.servers {
		if uuid != nil && server != *uuid {
			continue
		}
		for day, c := range st.pending {
			if day >= fromDay {
				add(server, day, c)
			}
		}
	}
	t.mu.Unlock()

	out := make(map[string][]Day, len(totals))
	for server, days := range totals {
		list := make([]Day, 0, len(days))
		for day, c := range days {
			list = append(list, Day{Date: day, Counters: c})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Date < list[j].Date })
		out[server] = list
	}
	return out, nil
}

// Usage returns the total traffic of a server from the given day on.
func (t *Tracker) Usage(uuid string, from time.Time) (Counters, error) {
	days, err := t.Daily(uuid, from)
	if err != nil {
		return Counters{}, err
	}
	var total Counters
	for _, d := range days {
		total = total.Add(d.Counters)
	}
	return total, nil
}

// Forget drops the in-memory state of a server, for example when it is deleted.
// Its stored days stay until they expire.
func (t *Tracker) Forget(uuid string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.servers, uuid)
	db := t.db()
	if db == nil {
		return
	}
	if err := db.Where("server_uuid = ?", uuid).Delete(&models.BandwidthState{}).Error; err != nil {
		log.WithFields(log.Fields{"server": uuid, "error": err}).Debug("bandwidth: could not remove the last network counters")
	}
}

// Prune removes days and counters older than the retention period.
func (t *Tracker) Prune() error {
	db := t.db()
	if db == nil {
		return nil
	}
	cutoff := t.now().UTC().Add(-Retention)
	if err := db.Where("day < ?", cutoff.Format(DayFormat)).Delete(&models.BandwidthDaily{}).Error; err != nil {
		return errors.Wrap(err, "bandwidth: failed to prune old traffic")
	}
	if err := db.Where("updated_at < ?", cutoff).Delete(&models.BandwidthState{}).Error; err != nil {
		return errors.Wrap(err, "bandwidth: failed to prune old counters")
	}
	return nil
}

// Run flushes pending traffic on an interval and prunes old rows once an hour,
// until the context ends. It flushes one last time before it returns.
func (t *Tracker) Run(ctx context.Context) {
	flush := time.NewTicker(FlushInterval)
	defer flush.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	if err := t.Prune(); err != nil {
		log.WithField("error", err).Warn("bandwidth: prune failed")
	}
	for {
		select {
		case <-ctx.Done():
			if err := t.Flush(); err != nil {
				log.WithField("error", err).Warn("bandwidth: final flush failed")
			}
			return
		case <-flush.C:
			if err := t.Flush(); err != nil {
				log.WithField("error", err).Warn("bandwidth: flush failed")
			}
		case <-prune.C:
			if err := t.Prune(); err != nil {
				log.WithField("error", err).Warn("bandwidth: prune failed")
			}
		}
	}
}
