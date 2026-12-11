package schedules

import (
	"context"
	"sort"
	"sync"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/google/uuid"
)

// Websocket events published while a schedule runs.
const (
	EventRunStarted   = "daemon schedule started"
	EventStep         = "daemon schedule step"
	EventRunCompleted = "daemon schedule completed"
)

// Run and step statuses.
const (
	StatusRunning = "running"
	StatusSuccess = "success"
	StatusFailed  = "failed"
	StatusAborted = "aborted"
	StatusSkipped = "skipped"
)

// HistorySize is the number of runs kept for each schedule.
const HistorySize = 20

var (
	ErrNotFound       = errors.Sentinel("schedules: schedule not found")
	ErrAlreadyRunning = errors.Sentinel("schedules: schedule is already running")
	ErrNotRunning     = errors.Sentinel("schedules: schedule is not running")
	ErrStopped        = errors.Sentinel("schedules: schedules are stopped for this server")
	ErrTooMany        = errors.Sentinel("schedules: too many schedules")
)

// StepRecord is the outcome of one executed step.
type StepRecord struct {
	Index      int    `json:"index"`
	Type       string `json:"type"`
	Status     string `json:"status"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

// RunRecord is the outcome of one run of a schedule.
type RunRecord struct {
	ID         string       `json:"id"`
	Schedule   string       `json:"schedule"`
	Trigger    string       `json:"trigger"`
	Status     string       `json:"status"`
	Error      string       `json:"error,omitempty"`
	StartedAt  time.Time    `json:"started_at"`
	FinishedAt *time.Time   `json:"finished_at,omitempty"`
	Steps      []StepRecord `json:"steps"`
}

// Status is a schedule together with its runtime state.
type Status struct {
	Schedule
	Running    bool        `json:"is_running"`
	CurrentRun string      `json:"current_run,omitempty"`
	NextRunAt  *time.Time  `json:"next_run_at,omitempty"`
	LastRunAt  *time.Time  `json:"last_run_at,omitempty"`
	History    []RunRecord `json:"history"`
}

type activeRun struct {
	id     string
	cancel context.CancelFunc
	done   chan struct{}
}

type entry struct {
	schedule Schedule
	history  []RunRecord
	running  *activeRun
	lastRun  time.Time
}

// Options configure a Manager.
type Options struct {
	// Persist is called with every schedule after the set changed.
	Persist func([]Schedule) error
	Logger  *log.Entry
}

// Manager runs the schedules of one server.
type Manager struct {
	target  Target
	opts    Options
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	entries map[string]*entry
	wg      sync.WaitGroup
	start   sync.Once
	stopped bool
	// now and newTimer are replaced in tests.
	now func() time.Time
}

// NewManager returns a Manager for target. Its runs stop when ctx is done.
func NewManager(ctx context.Context, target Target, opts Options) *Manager {
	if opts.Logger == nil {
		opts.Logger = log.WithField("subsystem", "schedules").WithField("server", target.ID())
	}
	c, cancel := context.WithCancel(ctx)
	return &Manager{target: target, opts: opts, ctx: c, cancel: cancel, entries: map[string]*entry{}, now: time.Now}
}

// Start begins evaluating the cron expressions once a minute. It is safe to
// call more than once.
func (m *Manager) Start() {
	m.start.Do(func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.stopped {
			return
		}
		m.wg.Add(1)
		go m.loop()
	})
}

func (m *Manager) loop() {
	defer m.wg.Done()
	for {
		now := m.now()
		next := now.Truncate(time.Minute).Add(time.Minute)
		timer := time.NewTimer(next.Sub(now))
		select {
		case <-m.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			m.Tick(next)
		}
	}
}

// Stop aborts every run and waits up to timeout for them to finish. Nothing
// can be started afterwards.
func (m *Manager) Stop(timeout time.Duration) bool {
	m.mu.Lock()
	m.stopped = true
	m.mu.Unlock()
	m.cancel()
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// Tick starts every enabled schedule whose cron expression matches t.
func (m *Manager) Tick(t time.Time) {
	m.mu.Lock()
	var due []string
	for id, e := range m.entries {
		s := e.schedule
		if s.Enabled && s.cron != nil && s.cron.Matches(t.In(s.loc)) {
			due = append(due, id)
		}
	}
	m.mu.Unlock()
	sort.Strings(due)
	for _, id := range due {
		if _, err := m.Trigger(id, "cron", false); err != nil && !errors.Is(err, ErrSkipped) {
			m.opts.Logger.WithField("schedule", id).WithField("error", err).Debug("scheduled run was not started")
		}
	}
}

// Replace sets the full list of schedules. Running schedules that are not in
// the list are aborted.
func (m *Manager) Replace(list []Schedule) ([]Status, error) {
	return m.apply(list, true)
}

// Sync adds or updates the given schedules and leaves the others alone.
func (m *Manager) Sync(list []Schedule) ([]Status, error) {
	return m.apply(list, false)
}

func (m *Manager) apply(list []Schedule, replace bool) ([]Status, error) {
	seen := map[string]bool{}
	for i := range list {
		if err := list[i].Validate(); err != nil {
			return nil, err
		}
		if seen[list[i].UUID] {
			return nil, errors.Errorf("schedules: duplicate schedule %s", list[i].UUID)
		}
		seen[list[i].UUID] = true
	}
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return nil, ErrStopped
	}
	count := len(list)
	if !replace {
		for id := range m.entries {
			if !seen[id] {
				count++
			}
		}
	}
	if count > MaxSchedules {
		m.mu.Unlock()
		return nil, ErrTooMany
	}
	if replace {
		for id, e := range m.entries {
			if !seen[id] {
				if e.running != nil {
					e.running.cancel()
				}
				delete(m.entries, id)
			}
		}
	}
	for _, s := range list {
		if e, ok := m.entries[s.UUID]; ok {
			e.schedule = s
		} else {
			m.entries[s.UUID] = &entry{schedule: s}
		}
	}
	m.mu.Unlock()
	m.persist()
	return m.List(), nil
}

// Delete removes a schedule and aborts it when it is running.
func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	e, ok := m.entries[id]
	if !ok {
		m.mu.Unlock()
		return ErrNotFound
	}
	if e.running != nil {
		e.running.cancel()
	}
	delete(m.entries, id)
	m.mu.Unlock()
	m.persist()
	return nil
}

func (m *Manager) persist() {
	if m.opts.Persist == nil {
		return
	}
	if err := m.opts.Persist(m.Schedules()); err != nil {
		m.opts.Logger.WithField("error", err).Warn("failed to save schedules")
	}
}

// Schedules returns the configured schedules ordered by name.
func (m *Manager) Schedules() []Schedule {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Schedule, 0, len(m.entries))
	for _, e := range m.entries {
		out = append(out, e.schedule)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].UUID < out[j].UUID
	})
	return out
}

func (m *Manager) status(e *entry) Status {
	st := Status{Schedule: e.schedule, History: append([]RunRecord(nil), e.history...)}
	if e.running != nil {
		st.Running = true
		st.CurrentRun = e.running.id
	}
	if !e.lastRun.IsZero() {
		t := e.lastRun
		st.LastRunAt = &t
	}
	if e.schedule.Enabled && e.schedule.cron != nil {
		if n := e.schedule.cron.Next(m.now().In(e.schedule.loc)); !n.IsZero() {
			st.NextRunAt = &n
		}
	}
	return st
}

// List returns every schedule with its runtime state.
func (m *Manager) List() []Status {
	list := m.Schedules()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(list))
	for _, s := range list {
		if e, ok := m.entries[s.UUID]; ok {
			out = append(out, m.status(e))
		}
	}
	return out
}

// Get returns one schedule with its runtime state.
func (m *Manager) Get(id string) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[id]
	if !ok {
		return Status{}, ErrNotFound
	}
	return m.status(e), nil
}

// ErrSkipped is returned when a run is not started because the schedule's
// online requirement or conditions are not met.
var ErrSkipped = errors.Sentinel("schedules: run skipped")

// Trigger starts a run of the schedule. Unless force is set, the run is
// skipped (and recorded as such) when the schedule should only run while the
// server is online or its conditions do not hold.
func (m *Manager) Trigger(id, trigger string, force bool) (string, error) {
	m.mu.Lock()
	if m.stopped || m.ctx.Err() != nil {
		m.mu.Unlock()
		return "", ErrStopped
	}
	e, ok := m.entries[id]
	if !ok {
		m.mu.Unlock()
		return "", ErrNotFound
	}
	s := e.schedule
	running := e.running != nil
	m.mu.Unlock()

	rec := RunRecord{ID: uuid.NewString(), Schedule: id, Trigger: trigger, StartedAt: m.now(), Steps: []StepRecord{}}
	if running {
		if trigger == "cron" {
			m.skip(id, rec, "previous run is still in progress")
		}
		return "", ErrAlreadyRunning
	}
	if !force {
		if s.OnlyWhenOnline && m.target.State() != "running" {
			m.skip(id, rec, "server is not online")
			return rec.ID, errors.WrapIf(ErrSkipped, "server is not online")
		}
		vars := builtins(m.target, s.Name, m.now())
		if ok, err := s.Conditions.Evaluate(m.target, vars); err != nil || !ok {
			reason := "conditions are not met"
			if err != nil {
				reason = err.Error()
			}
			m.skip(id, rec, reason)
			return rec.ID, errors.WrapIf(ErrSkipped, reason)
		}
	}

	m.mu.Lock()
	e, ok = m.entries[id]
	if !ok {
		m.mu.Unlock()
		return "", ErrNotFound
	}
	if e.running != nil {
		m.mu.Unlock()
		return "", ErrAlreadyRunning
	}
	if m.stopped {
		m.mu.Unlock()
		return "", ErrStopped
	}
	ctx, cancel := context.WithCancel(m.ctx)
	ar := &activeRun{id: rec.ID, cancel: cancel, done: make(chan struct{})}
	e.running = ar
	e.lastRun = rec.StartedAt
	s = e.schedule
	m.wg.Add(1)
	m.mu.Unlock()

	rec.Status = StatusRunning
	go m.run(ctx, cancel, ar, s, rec)
	return rec.ID, nil
}

func (m *Manager) skip(id string, rec RunRecord, reason string) {
	t := m.now()
	rec.Status = StatusSkipped
	rec.Error = reason
	rec.FinishedAt = &t
	m.mu.Lock()
	if e, ok := m.entries[id]; ok {
		e.addHistory(rec)
	}
	m.mu.Unlock()
}

func (e *entry) addHistory(rec RunRecord) {
	e.history = append(e.history, rec)
	if len(e.history) > HistorySize {
		e.history = append([]RunRecord(nil), e.history[len(e.history)-HistorySize:]...)
	}
}

// Abort cancels the current run of a schedule.
func (m *Manager) Abort(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[id]
	if !ok {
		return ErrNotFound
	}
	if e.running == nil {
		return ErrNotRunning
	}
	e.running.cancel()
	return nil
}

// Wait blocks until the current run of the schedule, if any, has finished or
// ctx is done.
func (m *Manager) Wait(ctx context.Context, id string) error {
	m.mu.Lock()
	e, ok := m.entries[id]
	var done chan struct{}
	if ok && e.running != nil {
		done = e.running.done
	}
	m.mu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) run(ctx context.Context, cancel context.CancelFunc, ar *activeRun, s Schedule, rec RunRecord) {
	defer m.wg.Done()
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			m.opts.Logger.WithField("panic", p).Error("schedule run panicked")
			rec.Status = StatusFailed
			rec.Error = "internal error"
		}
		t := m.now()
		rec.FinishedAt = &t
		m.mu.Lock()
		if e, ok := m.entries[s.UUID]; ok {
			e.addHistory(rec)
			if e.running == ar {
				e.running = nil
			}
		}
		m.mu.Unlock()
		m.target.Publish(EventRunCompleted, map[string]any{
			"schedule": s.UUID, "name": s.Name, "run_id": rec.ID, "status": rec.Status, "error": rec.Error,
			"duration_ms": t.Sub(rec.StartedAt).Milliseconds(),
		})
		close(ar.done)
	}()
	m.target.Publish(EventRunStarted, map[string]any{"schedule": s.UUID, "name": s.Name, "run_id": rec.ID, "trigger": rec.Trigger})
	r := &runner{m: m, s: s, rec: &rec, vars: map[string]string{}}
	err := r.execute(ctx)
	switch {
	case err == nil:
		rec.Status = StatusSuccess
	case ctx.Err() != nil:
		rec.Status = StatusAborted
		rec.Error = "run was aborted"
	default:
		rec.Status = StatusFailed
		rec.Error = err.Error()
	}
}
