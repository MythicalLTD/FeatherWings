package allocfw

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"

	"github.com/mythicalltd/featherwings/environment"
)

const (
	// HealInterval is how often the rules are checked for drift.
	HealInterval = 60 * time.Second
	// debounce groups bursts of allocation changes into one reconcile.
	debounce = 2 * time.Second
)

// Settings is the part of the Wings configuration this package reads.
type Settings struct {
	Enabled bool
	Backend string
}

// Options configures a Reconciler.
type Options struct {
	Runner Runner
	// Allocations returns the allocations of every server on the node.
	Allocations func() []environment.Allocations
	// Settings returns the current configuration.
	Settings func() Settings
	// Skip returns the addresses that never get a rule.
	Skip func() Skip
	// StatePath is where the families with applied rules are remembered, so
	// they are removed again when the feature is turned off.
	StatePath string
}

// Plan is the result of a reconcile or a dry run.
type Plan struct {
	DryRun           bool         `json:"dry_run"`
	Enabled          bool         `json:"enabled"`
	Backend          string       `json:"backend"`
	EffectiveBackend string       `json:"effective_backend,omitempty"`
	Reason           string       `json:"reason,omitempty"`
	Frontends        []string     `json:"frontends"`
	Notes            []string     `json:"notes"`
	Desired          int          `json:"desired_rules"`
	Families         []FamilyPlan `json:"families"`
	InSync           bool         `json:"in_sync"`
	Changed          bool         `json:"changed"`
	Error            string       `json:"error,omitempty"`
}

// Status is returned by GET /api/firewall/allocations.
type Status struct {
	Plan
	LastReconcileAt *time.Time `json:"last_reconcile_at,omitempty"`
	LastChangeAt    *time.Time `json:"last_change_at,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
}

type state struct {
	Applied map[Family]bool `json:"applied"`
	Updated time.Time       `json:"updated_at"`
}

// Reconciler keeps the rules in step with the allocations.
type Reconciler struct {
	opts    Options
	backend iptablesBackend
	trigger chan struct{}

	mu         sync.Mutex
	lastRun    *time.Time
	lastChange *time.Time
	lastError  string
}

// New creates a Reconciler. Runner defaults to the host.
func New(opts Options) *Reconciler {
	if opts.Runner == nil {
		opts.Runner = ExecRunner()
	}
	if opts.Allocations == nil {
		opts.Allocations = func() []environment.Allocations { return nil }
	}
	if opts.Settings == nil {
		opts.Settings = func() Settings { return Settings{} }
	}
	if opts.Skip == nil {
		opts.Skip = func() Skip { return Skip{} }
	}
	return &Reconciler{
		opts:    opts,
		backend: iptablesBackend{runner: opts.Runner},
		trigger: make(chan struct{}, 1),
	}
}

var defaultReconciler atomic.Pointer[Reconciler]

// SetDefault registers the Reconciler used by Trigger and the API.
func SetDefault(r *Reconciler) { defaultReconciler.Store(r) }

// Default returns the registered Reconciler, or nil.
func Default() *Reconciler { return defaultReconciler.Load() }

// Trigger asks the default Reconciler to run soon. It never blocks and does
// nothing before one is registered.
func Trigger() {
	if r := Default(); r != nil {
		r.Trigger()
	}
}

// Trigger asks for a reconcile soon; bursts are merged.
func (r *Reconciler) Trigger() {
	select {
	case r.trigger <- struct{}{}:
	default:
	}
}

// Run reconciles once, then on every trigger (debounced) and every
// HealInterval until ctx is done.
func (r *Reconciler) Run(ctx context.Context) {
	r.runLogged(ctx, "startup")
	ticker := time.NewTicker(HealInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.runLogged(ctx, "periodic check")
		case <-r.trigger:
			select {
			case <-ctx.Done():
				return
			case <-time.After(debounce):
			}
			r.runLogged(ctx, "change")
		}
	}
}

func (r *Reconciler) runLogged(ctx context.Context, why string) {
	p, err := r.Reconcile(ctx, false)
	if err != nil {
		log.WithField("reason", why).WithError(err).Warn("allocation firewall: reconcile failed")
		return
	}
	if p.Changed {
		log.WithFields(log.Fields{"reason": why, "rules": p.Desired, "enabled": p.Enabled}).Info("allocation firewall: rules updated")
	}
}

// Status returns a live view of the rules (a dry run) plus the last results.
func (r *Reconciler) Status(ctx context.Context) Status {
	p, err := r.Reconcile(ctx, true)
	r.mu.Lock()
	defer r.mu.Unlock()
	st := Status{Plan: p, LastReconcileAt: r.lastRun, LastChangeAt: r.lastChange, LastError: r.lastError}
	if err != nil && st.Error == "" {
		st.Error = err.Error()
	}
	return st
}

// Reconcile brings the rules in line with the allocations. With dryRun it only
// reports what it would change.
func (r *Reconciler) Reconcile(ctx context.Context, dryRun bool) (Plan, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	settings := r.opts.Settings()
	p := Plan{
		DryRun:    dryRun,
		Enabled:   settings.Enabled,
		Backend:   NormalizeBackend(settings.Backend),
		Frontends: []string{},
		Notes:     []string{},
		Families:  []FamilyPlan{},
	}
	st := r.loadState()

	effective, reason := "", ""
	if settings.Enabled {
		effective, reason = resolveBackend(p.Backend)
	}
	p.EffectiveBackend = effective
	p.Reason = reason

	var err error
	if effective == BackendIptables {
		err = r.reconcileEnabled(ctx, &p, st, dryRun)
	} else {
		// Disabled, or a backend this version cannot use: remove our rules.
		err = r.reconcileDisabled(ctx, &p, st, dryRun)
	}

	if !dryRun {
		now := time.Now()
		r.lastRun = &now
		if p.Changed {
			r.lastChange = &now
		}
		r.lastError = ""
		if err != nil {
			r.lastError = err.Error()
		}
	}
	if err != nil {
		p.Error = err.Error()
	}
	return p, err
}

func (r *Reconciler) reconcileEnabled(ctx context.Context, p *Plan, st state, dryRun bool) error {
	desired := DeriveDesired(r.opts.Allocations(), r.opts.Skip())
	p.Desired = desired.Count()
	p.Frontends = detectFrontends(ctx, r.opts.Runner)
	p.Notes = frontendNotes(p.Frontends)
	p.InSync = true

	var errs error
	for _, spec := range families {
		fp, err := r.backend.plan(ctx, spec, desired[spec.Family])
		if err != nil {
			errs = errors.Append(errs, errors.Wrap(err, string(spec.Family)))
			fp.Reason = err.Error()
			p.Families = append(p.Families, fp)
			p.InSync = false
			continue
		}
		if fp.Available && !fp.InSync {
			p.InSync = false
			if !dryRun {
				if err := r.backend.apply(ctx, spec, fp, desired[spec.Family]); err != nil {
					errs = errors.Append(errs, errors.Wrap(err, string(spec.Family)))
					fp.Reason = err.Error()
				} else {
					p.Changed = true
					fp.Applied = fp.Desired
				}
			}
		}
		if fp.Available && !dryRun && fp.Reason == "" {
			st.Applied[spec.Family] = true
		}
		if !fp.Available && fp.Desired > 0 {
			p.InSync = false
		}
		p.Families = append(p.Families, fp)
	}
	if !dryRun {
		if err := r.saveState(st); err != nil {
			errs = errors.Append(errs, err)
		}
	}
	return errs
}

// reconcileDisabled removes everything this package created. Families that
// never had rules applied are skipped, so nodes that never turned the feature
// on run no firewall command at all.
func (r *Reconciler) reconcileDisabled(ctx context.Context, p *Plan, st state, dryRun bool) error {
	p.InSync = true
	var errs error
	for _, spec := range families {
		if !st.Applied[spec.Family] {
			continue
		}
		fp, err := r.backend.planRemove(ctx, spec)
		if err != nil {
			errs = errors.Append(errs, err)
			continue
		}
		if !fp.InSync {
			p.InSync = false
			if !dryRun {
				if err := r.backend.remove(ctx, spec, fp); err != nil {
					errs = errors.Append(errs, errors.Wrap(err, string(spec.Family)))
					fp.Reason = err.Error()
					p.Families = append(p.Families, fp)
					continue
				}
				p.Changed = true
			}
		}
		if !dryRun {
			delete(st.Applied, spec.Family)
		}
		p.Families = append(p.Families, fp)
	}
	if !dryRun {
		if err := r.saveState(st); err != nil {
			errs = errors.Append(errs, err)
		}
	}
	return errs
}

func (r *Reconciler) loadState() state {
	st := state{Applied: map[Family]bool{}}
	if r.opts.StatePath == "" {
		return st
	}
	b, err := os.ReadFile(r.opts.StatePath)
	if err != nil {
		return st
	}
	if err := json.Unmarshal(b, &st); err != nil || st.Applied == nil {
		st.Applied = map[Family]bool{}
	}
	return st
}

func (r *Reconciler) saveState(st state) error {
	if r.opts.StatePath == "" {
		return nil
	}
	if len(st.Applied) == 0 {
		if err := os.Remove(r.opts.StatePath); err != nil && !os.IsNotExist(err) {
			return errors.Wrap(err, "remove allocation firewall state")
		}
		return nil
	}
	st.Updated = time.Now().UTC()
	b, err := json.Marshal(st)
	if err != nil {
		return errors.WithStack(err)
	}
	if err := os.MkdirAll(filepath.Dir(r.opts.StatePath), 0o700); err != nil {
		return errors.Wrap(err, "create allocation firewall state directory")
	}
	tmp := r.opts.StatePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return errors.Wrap(err, "write allocation firewall state")
	}
	return errors.Wrap(os.Rename(tmp, r.opts.StatePath), "write allocation firewall state")
}
