package server

import (
	"encoding/json"
	"sync"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/internal/bandwidth"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

type EggConfiguration struct {
	// The internal UUID of the Egg on the Panel.
	ID string `json:"id"`

	// Maintains a list of files that are blacklisted for opening/editing/downloading
	// or basically any type of access on the server by any user. This is NOT the same
	// as a per-user denylist, this is defined at the Egg level.
	FileDenylist []string `json:"file_denylist"`

	// Features is a map of feature identifiers to a list of console output strings
	// that should trigger a match (e.g., for things like EULA prompts).
	Features map[string][]string `json:"features"`
}

func (egg *EggConfiguration) UnmarshalJSON(b []byte) (err error) {
	type Alias EggConfiguration
	var AliasEggConfiguration Alias

	// try unmarshalling first
	if err := json.Unmarshal(b, &AliasEggConfiguration); err != nil {
		egg.Features = nil
	} else {
		egg.Features = AliasEggConfiguration.Features
	}

	egg.ID = AliasEggConfiguration.ID
	egg.FileDenylist = AliasEggConfiguration.FileDenylist

	return nil
}

type ConfigurationMeta struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// FileTrashConfiguration controls soft-delete behavior for file manager and SFTP.
type FileTrashConfiguration struct {
	Enabled       bool  `json:"enabled"`
	MaxSizeBytes  int64 `json:"max_size_bytes"`
	RetentionDays int   `json:"retention_days"`
}

// Configuration holds the configuration of a server. Its values live in an
// embedded struct, so that a sync from the Panel can replace all of them without
// also overwriting the mutex that guards them.
type Configuration struct {
	mu sync.RWMutex

	configurationData
}

type configurationData struct {
	// The unique identifier for the server that should be used when referencing
	// it against the Panel API (and internally). This will be used when naming
	// docker containers as well as in log output.
	Uuid string `json:"uuid"`

	// Pid is the database id from the panel that is guaranteed to be unique.
	// This is used for filesystem quota project IDs.
	Pid int `json:"id"`

	Meta ConfigurationMeta `json:"meta"`

	// Whether or not the server is in a suspended state. Suspended servers cannot
	// be started or modified except in certain scenarios by an admin user.
	Suspended bool `json:"suspended"`

	// The command that should be used when booting up the server instance.
	Invocation string `json:"invocation"`

	// By default this is false, however if selected within the Panel while installing or re-installing a
	// server, specific installation scripts will be skipped for the server process.
	SkipEggScripts bool `json:"skip_egg_scripts"`

	// An array of environment variables that should be passed along to the running
	// server process.
	EnvVars environment.Variables `json:"environment"`

	// Labels is a map of container labels that should be applied to the running server process.
	Labels map[string]string `json:"labels"`

	Allocations           environment.Allocations `json:"allocations"`
	Build                 environment.Limits      `json:"build"`
	CrashDetectionEnabled bool                    `json:"crash_detection_enabled"`
	// crashDetectionFromPanel is true when the panel sent crash_detection_enabled for this
	// server. Otherwise the node wide setting is read live (see CrashDetection).
	crashDetectionFromPanel bool
	Mounts                  []Mount `json:"mounts"`
	// Devices are host devices passed through to the container. Panels that
	// do not send them leave the container without extra devices.
	Devices []environment.Device `json:"devices,omitempty"`
	// CrashPolicy overrides the node wide crash detection limits for this
	// server. It is nil when the Panel does not send it.
	CrashPolicy *CrashPolicy     `json:"crash_policy,omitempty"`
	Egg         EggConfiguration `json:"egg,omitempty"`

	Container struct {
		// Defines the Docker image that will be used for this server
		Image string `json:"image,omitempty"`
	} `json:"container,omitempty"`

	FileTrash FileTrashConfiguration `json:"file_trash,omitempty"`

	// FastDL configuration for this server
	FastDL struct {
		// Enabled controls whether FastDL is enabled for this server
		Enabled bool `json:"enabled" default:"false"`
		// Directory is the relative path within the server directory to serve files from.
		// If empty, serves from the root of the server directory.
		// Example: "csgo" would serve files from /var/lib/featherpanel/volumes/{uuid}/csgo/
		Directory string `json:"directory" default:""`
	} `json:"fastdl,omitempty"`

	// AutoStart mirrors the panel setting "Start after node reconnect". It is nil when the
	// panel does not send it (older panels), which keeps the previous restore on boot behavior.
	AutoStart *AutoStartConfiguration `json:"auto_start,omitempty"`

	// Bandwidth holds the speed limit and transfer quota for this server. It is nil
	// when the panel does not send it (older panels): traffic is still counted, but
	// nothing is limited.
	Bandwidth *bandwidth.Config `json:"bandwidth,omitempty"`
}

// AutoStartConfiguration is the per server auto start block sent by the panel.
type AutoStartConfiguration struct {
	Enabled         bool `json:"enabled"`
	ManuallyStopped bool `json:"manually_stopped"`
	Delay           int  `json:"delay"`
}

// ShouldRestoreOnBoot reports whether a server that was running before Wings stopped
// may be started again when Wings boots.
func (c *Configuration) ShouldRestoreOnBoot() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.AutoStart == nil {
		return true
	}
	return c.AutoStart.Enabled && !c.AutoStart.ManuallyStopped
}

// BandwidthConfig returns the normalized bandwidth configuration, and false when
// the panel did not send one.
func (c *Configuration) BandwidthConfig() (bandwidth.Config, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.Bandwidth == nil {
		return bandwidth.Config{}, false
	}
	return c.Bandwidth.Normalized(), true
}

// sanitizedDevices returns the host devices from the Panel that may be passed
// through to the container, logging the ones that are dropped.
func (s *Server) sanitizedDevices() []environment.Device {
	s.cfg.mu.RLock()
	devices := append([]environment.Device(nil), s.cfg.Devices...)
	s.cfg.mu.RUnlock()
	clean, errs := environment.SanitizeDevices(devices)
	for _, err := range errs {
		s.Log().WithField("error", err).Warn("ignoring a device from the panel configuration")
	}
	return clean
}

func (s *Server) Config() *Configuration {
	s.cfg.mu.RLock()
	defer s.cfg.mu.RUnlock()
	return &s.cfg
}

// snapshot returns a copy of the configuration that is read while holding the
// lock, so it is consistent and safe to use without holding the lock.
func (c *Configuration) snapshot() Configuration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return Configuration{configurationData: c.configurationData}
}

// DiskSpace returns the amount of disk space available to a server in bytes.
func (s *Server) DiskSpace() int64 {
	s.cfg.mu.RLock()
	defer s.cfg.mu.RUnlock()
	return s.cfg.Build.DiskSpace * 1024.0 * 1024.0
}

func (s *Server) MemoryLimit() int64 {
	s.cfg.mu.RLock()
	defer s.cfg.mu.RUnlock()
	return s.cfg.Build.MemoryLimit
}

func (c *Configuration) GetUuid() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Uuid
}

func (c *Configuration) GetPID() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Pid
}

// AllocationsSnapshot returns a deep copy of the current host port mappings.
func (c *Configuration) AllocationsSnapshot() environment.Allocations {
	c.mu.RLock()
	defer c.mu.RUnlock()
	current := c.Allocations
	copy := environment.Allocations{ForceOutgoingIP: current.ForceOutgoingIP, Mappings: make(map[string][]int, len(current.Mappings))}
	if current.DefaultMapping != nil {
		copy.DefaultMapping = &environment.DefaultAllocationMapping{Ip: current.DefaultMapping.Ip, Port: current.DefaultMapping.Port}
	}
	for address, ports := range current.Mappings {
		copy.Mappings[address] = append([]int(nil), ports...)
	}
	return copy
}

func (c *Configuration) SetSuspended(s bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Suspended = s
}

// SetFastDL updates the FastDL configuration for this server.
func (c *Configuration) SetFastDL(enabled bool, directory string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.FastDL.Enabled = enabled
	c.FastDL.Directory = directory
}

// GetFastDL returns the FastDL configuration for this server.
func (c *Configuration) GetFastDL() (enabled bool, directory string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.FastDL.Enabled, c.FastDL.Directory
}

// FileTrashEnabled reports whether deleted files should be moved to trash.
func (s *Server) FileTrashEnabled() bool {
	s.cfg.mu.RLock()
	defer s.cfg.mu.RUnlock()
	return s.cfg.FileTrash.Enabled
}

// FileTrashLimits returns retention limits synced from the Panel.
func (s *Server) FileTrashLimits() filesystem.TrashLimits {
	s.cfg.mu.RLock()
	defer s.cfg.mu.RUnlock()
	return filesystem.TrashLimits{
		MaxSizeBytes:  s.cfg.FileTrash.MaxSizeBytes,
		RetentionDays: s.cfg.FileTrash.RetentionDays,
	}
}

// CrashDetection reports whether Wings may restart this server after a crash. The node
// wide crash_detection.enabled setting is read live, so turning it off in the config
// applies right away instead of waiting for the next server sync or a Wings restart.
func (c *Configuration) CrashDetection() bool {
	if !config.Get().System.CrashDetection.CrashDetectionEnabled {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.crashDetectionFromPanel {
		return c.CrashDetectionEnabled
	}
	return true
}
