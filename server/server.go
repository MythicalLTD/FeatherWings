package server

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/asaskevich/govalidator"
	"github.com/creasty/defaults"
	"github.com/goccy/go-json"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/events"
	"github.com/mythicalltd/featherwings/internal/models"
	"github.com/mythicalltd/featherwings/networkmanager"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/server/backup"
	"github.com/mythicalltd/featherwings/server/collab"
	"github.com/mythicalltd/featherwings/server/diff"
	"github.com/mythicalltd/featherwings/server/filesystem"
	"github.com/mythicalltd/featherwings/server/filesystem/quotas"
	"github.com/mythicalltd/featherwings/server/operations"
	"github.com/mythicalltd/featherwings/server/schedules"
	"github.com/mythicalltd/featherwings/system"
)

// Server is the high level definition for a server instance being controlled
// by Wings.
type Server struct {
	// Internal mutex used to block actions that need to occur sequentially, such as
	// writing the configuration to the disk.
	sync.RWMutex
	ctx       context.Context
	ctxCancel *context.CancelFunc

	emitterLock sync.Mutex
	powerLock   *system.Locker

	// Maintains the configuration for the server. This is the data that gets returned by the Panel
	// such as build settings and container images.
	cfg    Configuration
	client remote.Client

	// The crash handler for this server instance.
	crasher CrashHandler

	resources   ResourceUsage
	bw          bandwidthLimiter
	Environment environment.ProcessEnvironment `json:"-"`

	fs *filesystem.Filesystem
	diskLimitMu sync.Mutex

	// Events emitted by the server instance.
	emitter *events.Bus

	// Defines the process configuration for the server instance. This is dynamically
	// fetched from the FeatherPanel Server instance each time the server process is
	// started, and then cached here.
	procConfig *remote.ProcessConfiguration

	// Tracks the installation process for this server and prevents a server from running
	// two installer processes at the same time. This also allows us to cancel a running
	// installation process, for example when a server is deleted from the panel while the
	// installer process is still running.
	installing   *system.AtomicBool
	transferring *system.AtomicBool
	restoring    *system.AtomicBool
	// lifecycleMu makes the check-and-set of the installing, transferring and
	// restoring states a single step, so that only one of them runs at a time.
	lifecycleMu sync.Mutex

	// The console throttler instance used to control outputs.
	throttler    *ConsoleThrottle
	throttleOnce sync.Once
	sftpBag      *system.ContextBag

	// Tracks open websocket connections for the server.
	wsBag       *WebsocketBag
	wsBagLocker sync.Mutex

	// Collaborative file editing sessions for this server.
	collabOnce sync.Once
	collab     *collab.Manager

	// File revision history for this server.
	diffOnce sync.Once
	diff     *diff.Manager

	// Asynchronous filesystem operations for this server.
	operationsOnce sync.Once
	operations     *operations.Manager

	sinks map[system.SinkName]*system.SinkPool

	logSink     *system.SinkPool
	installSink *system.SinkPool

	// Tracks Docker runtime health for reconciliation (FeatherPanel#199).
	runtimeOnce sync.Once
	runtime     *runtimeTracker

	// Runs state reports one at a time, in the order they were queued.
	stateReports stateReporter

	// Cancel functions for backups and installations that can be aborted.
	aborts abortRegistry

	// Daemon side schedules of this server.
	schedulesOnce sync.Once
	schedules     *schedules.Manager
}

// New returns a new server instance with a context and all of the default
// values set on the struct.
func New(client remote.Client) (*Server, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := Server{
		ctx:          ctx,
		ctxCancel:    &cancel,
		client:       client,
		installing:   system.NewAtomicBool(false),
		transferring: system.NewAtomicBool(false),
		restoring:    system.NewAtomicBool(false),
		powerLock:    system.NewLocker(),
		sinks: map[system.SinkName]*system.SinkPool{
			system.LogSink:     system.NewSinkPool(),
			system.InstallSink: system.NewSinkPool(),
		},
	}
	if err := defaults.Set(&s); err != nil {
		return nil, errors.Wrap(err, "server: could not set default values for struct")
	}
	if err := defaults.Set(&s.cfg); err != nil {
		return nil, errors.Wrap(err, "server: could not set defaults for server configuration")
	}
	s.resources.State = system.NewAtomicString(environment.ProcessOfflineState)
	return &s, nil
}

// CleanupForDestroy stops all running background tasks for this server that are
// using the context on the server struct. This will cancel any running install
// processes for the server as well.
func (s *Server) CleanupForDestroy() {
	s.stopSchedules()
	s.CtxCancel()
	s.Events().Destroy()
	s.DestroyAllSinks()
	s.Websockets().CancelAll()
	_ = s.Diff().Close()
	s.powerLock.Destroy()
	models.ForgetServerActivity(s.ID())
}
func (s *Server) CleanupForRejectedRegistration() {
	s.stopSchedulesPreservingSaved()
	s.cleanupRuntime()
}
func (s *Server) cleanupRuntime() {
	s.CtxCancel()
	s.Events().Destroy()
	s.DestroyAllSinks()
	s.Websockets().CancelAll()
	_ = s.Diff().Close()
	s.powerLock.Destroy()
}

// ID returns the UUID for the server instance.
func (s *Server) ID() string {
	return s.Config().GetUuid()
}

// Cancels the context assigned to this server instance. Assuming background tasks
// are using this server's context for things, all of the background tasks will be
// stopped as a result.
func (s *Server) CtxCancel() {
	if s.ctxCancel != nil {
		(*s.ctxCancel)()
	}
}

// Returns a context instance for the server. This should be used to allow background
// tasks to be canceled if the server is removed. It will only be canceled when the
// application is stopped or if the server gets deleted.
func (s *Server) Context() context.Context {
	return s.ctx
}

// DetermineServerTimezone checks the envvars for a non-empty SERVER_TIMEZONE key,
// validates if it's a valid timezone, and returns it. If not, returns the defaultTimezone.
func DetermineServerTimezone(envvars map[string]interface{}, defaultTimezone string) string {
	// Check if SERVER_TIMEZONE exists in envvars and is non-empty
	timezone, ok := envvars["SERVER_TIMEZONE"].(string)
	if ok && timezone != "" {
		// Validate the timezone
		_, err := time.LoadLocation(timezone)
		if err == nil {
			// Valid timezone, return it
			return timezone
		}
		// Invalid timezone, fall through to return defaultTimezone
	}

	// Return the defaultTimezone if SERVER_TIMEZONE is not set, empty, or invalid
	return defaultTimezone
}

// parseInvocation parses the start command in the same way we already do in the entrypoint
// We can use this to set the container command with all variables replaced.
func parseInvocation(invocation string, envvars map[string]interface{}, memory int64, port int, ip string) (parsed string) {
	// Replace "{{" and "}}" with "${" and "}" respectively
	invocation = strings.ReplaceAll(invocation, "{{", "${")
	invocation = strings.ReplaceAll(invocation, "}}", "}")

	// Regex to find protected segments
	reProtected := regexp.MustCompile(`\[\[.*?\]\]`)

	// Get all protected segments
	protectedSegments := reProtected.FindAllString(invocation, -1)

	// Replace ${varname} with varval if not in protected segments
	for varname, varval := range envvars {
		placeholder := fmt.Sprintf("${%s}", varname)

		// Temporarily replace protected segments with placeholders to prevent replacements within them
		tempSegments := make([]string, len(protectedSegments))
		for i, segment := range protectedSegments {
			tempSegments[i] = fmt.Sprintf("__PROTECTED_SEGMENT_%d__", i)
			invocation = strings.Replace(invocation, segment, tempSegments[i], 1)
		}

		// Replace the placeholders outside of protected segments
		invocation = strings.ReplaceAll(invocation, placeholder, fmt.Sprint(varval))

		// Restore protected segments
		for i, segment := range tempSegments {
			invocation = strings.Replace(invocation, segment, protectedSegments[i], 1)
		}
	}

	// Replace the defaults with their configured values.
	invocation = strings.ReplaceAll(invocation, "${SERVER_PORT}", strconv.Itoa(port))
	invocation = strings.ReplaceAll(invocation, "${SERVER_MEMORY}", strconv.Itoa(int(memory)))
	invocation = strings.ReplaceAll(invocation, "${SERVER_IP}", ip)

	return invocation
}

// Returns all of the environment variables that should be assigned to a running
// server instance.
func (s *Server) GetEnvironmentVariables() []string {
	var defaultIp string
	var defaultPort int
	if m := s.Config().Allocations.DefaultMapping; m != nil {
		defaultIp, defaultPort = m.Ip, m.Port
	}

	out := []string{
		fmt.Sprintf("TZ=%s", DetermineServerTimezone(s.Config().EnvVars, config.Get().System.Timezone)),
		fmt.Sprintf("STARTUP=%s", parseInvocation(s.Config().Invocation, s.Config().EnvVars, s.MemoryLimit(), defaultPort, defaultIp)),
		fmt.Sprintf("SERVER_MEMORY=%d", s.MemoryLimit()),
		fmt.Sprintf("SERVER_IP=%s", defaultIp),
		fmt.Sprintf("SERVER_PORT=%d", defaultPort),
	}

eloop:
	for k := range s.Config().EnvVars {
		// Don't allow any environment variables that we have already set above.
		for _, e := range out {
			if strings.HasPrefix(e, strings.ToUpper(k)+"=") {
				continue eloop
			}
		}

		out = append(out, fmt.Sprintf("%s=%s", strings.ToUpper(k), s.Config().EnvVars.Get(k)))
	}

	return out
}

func (s *Server) Log() *log.Entry {
	return log.WithField("server", s.ID())
}

// Sync syncs the state of the server on the Panel with Wings. This ensures that
// we're always using the state of the server from the Panel and allows us to
// not require successful API calls to Wings to do things.
//
// This also means mass actions can be performed against servers on the Panel
// and they will automatically sync with Wings when the server is started.
func (s *Server) Sync() error {
	cfg, err := s.client.GetServerConfiguration(s.Context(), s.ID())
	if err != nil {
		if err := remote.AsRequestError(err); err != nil && err.StatusCode() == http.StatusNotFound {
			return &serverDoesNotExist{}
		}
		return errors.WithStackIf(err)
	}

	// Serialize allocation validation and configuration replacement with
	// Network Manager topology commits. Existing legacy conflicts are allowed
	// unless this update introduces a new one.
	if err := func() error {
		unlock := networkmanager.LockAllocationMutation()
		defer unlock()
		if network := networkmanager.Default(); network != nil {
			var incoming configurationData
			if err := json.Unmarshal(cfg.Settings, &incoming); err != nil {
				return errors.WithStackIf(err)
			}
			currentAllocations := s.Config().AllocationsSnapshot()
			current := networkmanager.BindingsFromAllocations(s.ID(), currentAllocations)
			proposed := networkmanager.BindingsFromAllocations(s.ID(), incoming.Allocations)
			if conflicts := network.CheckAllocationChanges(current, proposed); len(conflicts) > 0 {
				// A rejected port change must not prevent the Panel from revoking
				// access in the same configuration response.
				if localID := s.ID(); govalidator.IsUUID(incoming.Uuid) && localID != "" && localID == incoming.Uuid {
					if incoming.Suspended {
						s.Config().SetSuspended(true)
						s.Websockets().CancelAll()
						s.Sftp().CancelAll()
						if s.Environment.State() != environment.ProcessOfflineState {
							s.Log().Info("server suspended with running process state, terminating now")
							go func(s *Server) {
								if err := s.Environment.WaitForStop(s.Context(), time.Minute, true); err != nil {
									s.Log().WithField("error", err).Warn("failed to terminate server environment after suspension")
								}
							}(s)
						}
					}
					if incoming.Build.DiskSpace > 0 {
						requestedLimit := incoming.Build.DiskSpace * 1024 * 1024
						s.diskLimitMu.Lock()
						currentLimit := s.DiskSpace()
						if currentLimit == 0 || requestedLimit < currentLimit {
							if limitErr := s.syncDiskLimitLocked(requestedLimit); limitErr != nil {
								s.Log().WithField("error", limitErr).Warn("failed to apply reduced disk limit while rejecting conflicting allocations")
							} else {
								s.cfg.mu.Lock()
								if s.cfg.Build.DiskSpace == 0 || incoming.Build.DiskSpace < s.cfg.Build.DiskSpace {
									s.cfg.Build.DiskSpace = incoming.Build.DiskSpace
								}
								s.cfg.mu.Unlock()
							}
						}
						s.diskLimitMu.Unlock()
					}
				}
				return &networkmanager.AllocationConflictError{Conflicts: conflicts}
			}
		}
		return s.SyncWithConfiguration(cfg)
	}(); err != nil {
		return errors.WithStackIf(err)
	}

	// Update the disk space limits for the server whenever the configuration for
	// it changes.
	if err := s.syncDiskLimit(); err != nil {
		return err
	}

	s.SyncWithEnvironment()

	// If the server is suspended immediately disconnect all open websocket connections
	// and any connected SFTP clients. We don't need to worry about revoking any JWTs
	// here since they'll be blocked from re-connecting to the websocket anyways. This
	// just forces the client to disconnect and attempt to reconnect (rather than waiting
	// on them to send a message and hit that disconnect logic).
	if s.IsSuspended() {
		s.Websockets().CancelAll()
		s.Sftp().CancelAll()
	}

	return nil
}

// SyncWithConfiguration accepts a configuration object for a server and will
// sync all values with the existing server state. This only replaces the
// existing configuration and process configuration for the server. The
// underlying environment will not be affected. This is because this function
// can be called from scoped where the server may not be fully initialized,
// therefore other things like the filesystem and environment may not exist yet.
func (s *Server) SyncWithConfiguration(cfg remote.ServerConfigurationResponse) error {
	prevEnabled, prevDirectory := s.Config().GetFastDL()

	c := configurationData{
		CrashDetectionEnabled: config.Get().System.CrashDetection.CrashDetectionEnabled,
	}
	if err := json.Unmarshal(cfg.Settings, &c); err != nil {
		return errors.WithStackIf(err)
	}

	// Only accept a UUID from the Panel, and never allow it to change once the
	// server has been created.
	if !govalidator.IsUUID(c.Uuid) {
		return errors.New("server: configuration returned by the Panel contains an invalid server uuid")
	}
	if id := s.ID(); id != "" && id != c.Uuid {
		return errors.New("server: configuration returned by the Panel is for a different server")
	}

	// Older panels omit fastdl from settings; preserve in-memory FastDL across Sync/restart.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(cfg.Settings, &raw); err == nil {
		_, c.crashDetectionFromPanel = raw["crash_detection_enabled"]
		if _, ok := raw["fastdl"]; !ok {
			c.FastDL.Enabled = prevEnabled
			c.FastDL.Directory = prevDirectory
		}
	}

	s.cfg.mu.Lock()
	defer s.cfg.mu.Unlock()

	// Only replace the values, never the mutex, since other goroutines may be
	// waiting to acquire it and would never be woken if it were overwritten.
	s.cfg.configurationData = c

	s.Lock()
	s.procConfig = cfg.ProcessConfiguration
	s.Unlock()

	// The allocations may have changed; the hook only queues a reconcile.
	notifyAllocationsChanged()

	return nil
}

// Reads the log file for a server up to a specified number of bytes.
func (s *Server) ReadLogfile(len int) ([]string, error) {
	return s.Environment.Readlog(len)
}

// Initializes a server instance. This will run through and ensure that the environment
// for the server is setup, and that all of the necessary files are created.
func (s *Server) CreateEnvironment() error {
	// Ensure the data directory exists before getting too far through this process.
	if err := s.EnsureDataDirectoryExists(); err != nil {
		return err
	}

	cfg := config.Get()
	if cfg.System.MachineID.Enable {
		// Hytale wants a machine-id in order to encrypt tokens for the server. So
		// write a machine-id file for the server that contains the server's UUID
		// without any dashes.
		p := filepath.Join(cfg.System.MachineID.Directory, s.ID())
		machineID := append(bytes.ReplaceAll([]byte(s.ID()), []byte{'-'}, []byte{}), '\n')
		if err := os.WriteFile(p, machineID, 0o644); err != nil {
			return fmt.Errorf("failed to write machine-id (at '%s') for server '%s': %w", p, s.ID(), err)
		}
	}

	return s.Environment.Create()
}

// Checks if the server is marked as being suspended or not on the system.
func (s *Server) IsSuspended() bool {
	return s.Config().Suspended
}

func (s *Server) ProcessConfiguration() *remote.ProcessConfiguration {
	s.RLock()
	defer s.RUnlock()

	return s.procConfig
}

// Filesystem returns an instance of the filesystem for this server.
func (s *Server) Filesystem() *filesystem.Filesystem {
	return s.fs
}

var (
	ensureQuota = quotas.EnsureQuota
	setQuota    = quotas.SetQuota
	getQuota    = quotas.GetQuota
)

// syncDiskLimit applies the server's disk limit. With quotas the server's data
// directory is made first when it is missing, for example after it was
// removed by hand, and its quota project is set on it again; otherwise the
// quota can't be applied and a reinstall, which is the way to restore the
// directory, would fail before it gets to make it.
func (s *Server) syncDiskLimit() error {
	s.diskLimitMu.Lock()
	defer s.diskLimitMu.Unlock()
	return s.syncDiskLimitLocked(s.DiskSpace())
}
func (s *Server) syncDiskLimitTo(limit int64) error {
	s.diskLimitMu.Lock()
	defer s.diskLimitMu.Unlock()
	return s.syncDiskLimitLocked(limit)
}
func (s *Server) syncDiskLimitLocked(limit int64) error {
	if !config.Get().System.Quotas.Enabled {
		s.fs.SetDiskLimit(limit)
		return nil
	}
	if err := s.EnsureDataDirectoryExists(); err != nil {
		return err
	}
	if err := ensureQuota(s.Config().Pid, s.ID()); err != nil {
		return err
	}
	return setQuota(limit, s.ID())
}

// EnsureDataDirectoryExists ensures that the data directory for the server
// instance exists.
func (s *Server) EnsureDataDirectoryExists() error {
	if _, err := os.Lstat(s.fs.Path()); err != nil {
		if os.IsNotExist(err) {
			s.Log().Debug("server: creating root directory and setting permissions")
			if err := os.MkdirAll(s.fs.Path(), 0o700); err != nil {
				return errors.WithStack(err)
			}
			if err := s.fs.Chown("/"); err != nil {
				s.Log().WithField("error", err).Warn("server: failed to chown server data directory")
			}
		} else {
			return errors.WrapIf(err, "server: failed to stat server root directory")
		}
	}
	return nil
}

// IsRunning determines if the server state is running or not. This is different
// from the environment state, it is simply the tracked state from this daemon
// instance, and not the response from Docker.
func (s *Server) IsRunning() bool {
	st := s.Environment.State()

	return st == environment.ProcessRunningState || st == environment.ProcessStartingState
}

// APIResponse is a type returned when requesting details about a single server
// instance on Wings. This includes the information needed by the Panel in order
// to show resource utilization and the current state on this system.
type APIResponse struct {
	State         string        `json:"state"`
	IsSuspended   bool          `json:"is_suspended"`
	Utilization   ResourceUsage `json:"utilization"`
	Configuration Configuration `json:"configuration"`
	Runtime       RuntimeInfo   `json:"runtime"`
}

// ToAPIResponse returns the server struct as an API object that can be consumed
// by callers.
func (s *Server) ToAPIResponse() APIResponse {
	return APIResponse{
		State:         s.Environment.State(),
		IsSuspended:   s.IsSuspended(),
		Utilization:   s.Proc(),
		Configuration: s.cfg.snapshot(),
		Runtime:       s.Runtime(),
	}
}

func (s *Server) RemoveAllServerBackups() error {
	sp := path.Join(config.Get().System.BackupDirectory, s.ID())
	// This should never be possible, but we'll check it anyway.
	if sp == config.Get().System.BackupDirectory {
		return errors.New("invalid server, cannot delete backup dir")
	}
	localErr := os.RemoveAll(sp)

	// Also forget PBS snapshots for this server when PBS is enabled.
	if config.Get().System.Backups.PBS.Enabled {
		if err := backup.ForgetServerSnapshots(s.Context(), s.ID()); err != nil {
			s.Log().WithField("error", err).Warn("failed to forget PBS snapshots while removing server backups")
			if localErr == nil {
				localErr = err
			}
		}
	}
	// Forget restic and kopia snapshots of this server when those adapters are enabled.
	if config.Get().System.Backups.Restic.Enabled {
		if err := backup.ForgetResticServerSnapshots(s.Context(), s.ID()); err != nil {
			s.Log().WithField("error", err).Warn("failed to forget restic snapshots while removing server backups")
			if localErr == nil {
				localErr = err
			}
		}
	}
	if config.Get().System.Backups.Kopia.Enabled {
		if err := backup.ForgetKopiaServerSnapshots(s.Context(), s.ID()); err != nil {
			s.Log().WithField("error", err).Warn("failed to forget kopia snapshots while removing server backups")
			if localErr == nil {
				localErr = err
			}
		}
	}
	return localErr
}
