package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"emperror.dev/errors"
	"github.com/google/uuid"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/server/backup"
	"github.com/mythicalltd/featherwings/server/schedules"
	"github.com/mythicalltd/featherwings/system"
)

// schedulesStopTimeout bounds how long a server deletion waits for running
// schedules to finish.
const schedulesStopTimeout = 15 * time.Second

// Schedules returns the daemon schedule manager of the server, loading the
// saved schedules the first time it is called.
func (s *Server) Schedules() *schedules.Manager {
	s.schedulesOnce.Do(func() {
		s.schedules = schedules.NewManager(s.Context(), scheduleTarget{s}, schedules.Options{
			Persist: s.saveSchedules,
			Logger:  s.Log().WithField("subsystem", "schedules"),
		})
		if list, err := s.loadSchedules(); err != nil {
			s.Log().WithField("error", err).Warn("failed to load saved schedules")
		} else if len(list) > 0 {
			if _, err := s.schedules.Sync(list); err != nil {
				s.Log().WithField("error", err).Warn("failed to apply saved schedules")
			}
		}
		s.schedules.Start()
	})
	return s.schedules
}

// stopSchedules aborts running schedules and removes the saved ones. It is
// used when the server is deleted.
func (s *Server) stopSchedules() { s.stopSchedulesWithPersistence(false) }
func (s *Server) stopSchedulesPreservingSaved() { s.stopSchedulesWithPersistence(true) }
func (s *Server) stopSchedulesWithPersistence(preserve bool) {
	s.schedulesOnce.Do(func() {})
	if s.schedules != nil && !s.schedules.Stop(schedulesStopTimeout) { s.Log().Warn("schedules did not stop in time") }
	if !preserve { if p := s.schedulesPath(); p != "" { _ = os.Remove(p) } }
}

func (s *Server) schedulesPath() string {
	root := config.Get().System.RootDirectory
	if root == "" || s.ID() == "" {
		return ""
	}
	return filepath.Join(root, "schedules", s.ID()+".json")
}

func (s *Server) loadSchedules() ([]schedules.Schedule, error) {
	p := s.schedulesPath()
	if p == "" {
		return nil, nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var list []schedules.Schedule
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, errors.WrapIf(err, "server/schedules: invalid saved schedules")
	}
	return list, nil
}

func (s *Server) saveSchedules(list []schedules.Schedule) error {
	p := s.schedulesPath()
	if p == "" {
		return nil
	}
	if len(list) == 0 {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".schedules-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// scheduleTarget lets the schedule engine act on the server.
type scheduleTarget struct{ s *Server }

func (t scheduleTarget) ID() string   { return t.s.ID() }
func (t scheduleTarget) Name() string { return t.s.Config().Meta.Name }

func (t scheduleTarget) State() string {
	if t.s.Environment == nil {
		return environment.ProcessOfflineState
	}
	return t.s.Environment.State()
}

func (t scheduleTarget) Usage() schedules.Usage {
	p := t.s.Proc()
	u := schedules.Usage{CPUPercent: p.CpuAbsolute}
	limit := uint64(0)
	if l := t.s.MemoryLimit(); l > 0 {
		limit = uint64(l)
	} else if p.MemoryLimit > 0 {
		limit = p.MemoryLimit
	}
	if limit > 0 {
		u.MemoryPercent = float64(p.Memory) / float64(limit) * 100
	}
	if fs := t.s.Filesystem(); fs != nil {
		if max := fs.MaxDisk(); max > 0 {
			u.DiskPercent = float64(fs.CachedUsage()) / float64(max) * 100
		}
	}
	return u
}

func (t scheduleTarget) SendCommand(command string) error {
	if t.s.Environment == nil {
		return errors.New("server environment is not available")
	}
	return t.s.Environment.SendCommand(command)
}

func (t scheduleTarget) Power(ctx context.Context, action string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	pa := PowerAction(action)
	if !pa.IsValid() {
		return errors.Errorf("invalid power action %q", action)
	}
	return t.s.HandlePowerAction(pa)
}

func (t scheduleTarget) Backup(ctx context.Context, adapter, ignore string) (string, error) {
	id := uuid.NewString()
	var b backup.BackupInterface
	switch backup.AdapterType(adapter) {
	case backup.LocalBackupAdapter:
		b = backup.NewLocal(t.s.client, id, t.s.ID(), ignore)
	case backup.S3BackupAdapter:
		b = backup.NewS3(t.s.client, id, t.s.ID(), ignore)
	case backup.PBSBackupAdapter:
		b = backup.NewPBS(t.s.client, id, t.s.ID(), ignore)
	case backup.ResticAdapter:
		b = backup.NewRestic(t.s.client, id, t.s.ID(), ignore)
	case backup.KopiaAdapter:
		b = backup.NewKopia(t.s.client, id, t.s.ID(), ignore)
	default:
		return "", errors.Errorf("unsupported backup adapter %q", adapter)
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			t.s.AbortBackup(id)
		case <-done:
		}
	}()
	if err := t.s.Backup(b); err != nil {
		return id, err
	}
	return id, nil
}

func (t scheduleTarget) SubscribeConsole() (<-chan string, func()) {
	raw := make(chan []byte, 256)
	out := make(chan string, 256)
	pool := t.s.Sink(system.LogSink)
	pool.On(raw)
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer close(out)
		for {
			select {
			case <-stop:
				return
			case b, ok := <-raw:
				if !ok {
					return
				}
				select {
				case out <- string(b):
				case <-stop:
					return
				}
			}
		}
	}()
	var once sync.Once
	return out, func() {
		once.Do(func() {
			close(stop)
			<-finished
			pool.Off(raw)
		})
	}
}

func (t scheduleTarget) RecentConsole(n int) []string {
	if t.s.Environment == nil {
		return nil
	}
	lines, err := t.s.Environment.Readlog(n)
	if err != nil {
		return nil
	}
	return lines
}

func (t scheduleTarget) Files() schedules.FileOps {
	return schedules.FilesystemOps{
		FS:    t.s.Filesystem(),
		Trash: t.s.FileTrashLimits(),
		OnChange: func(p string) {
			_ = t.s.Diff().ForgetFile(p)
		},
	}
}

func (t scheduleTarget) Publish(event string, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	t.s.Events().Publish(event, string(b))
}
