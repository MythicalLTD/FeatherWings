package config

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/gbrlsnchs/jwt/v3"

	"emperror.dev/errors"
	"github.com/acobaugh/osrelease"
	"github.com/apex/log"
	"github.com/creasty/defaults"
	"gopkg.in/yaml.v2"

	"github.com/mythicalltd/featherwings/system"
)

const DefaultLocation = "/etc/featherpanel/config.yml"

// DefaultTLSConfig sets sane defaults to use when configuring the internal
// webserver to listen for public connections.
//
// @see https://blog.cloudflare.com/exposing-go-on-the-internet
var DefaultTLSConfig = &tls.Config{
	NextProtos: []string{"h2", "http/1.1"},
	CipherSuites: []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	},
	PreferServerCipherSuites: true,
	MinVersion:               tls.VersionTLS12,
	MaxVersion:               tls.VersionTLS13,
	CurvePreferences:         []tls.CurveID{tls.X25519, tls.CurveP256},
}

var (
	mu            sync.RWMutex
	_config       *Configuration
	_jwtAlgo      *jwt.HMACSHA
	_debugViaFlag bool
)

// Locker specific to writing the configuration to the disk, this happens
// in areas that might already be locked, so we don't want to crash the process.
var _writeLock sync.Mutex

// SftpConfiguration defines the configuration of the internal SFTP server.
type SftpConfiguration struct {
	// The bind address of the SFTP server.
	Address string `default:"0.0.0.0" json:"bind_address" yaml:"bind_address"`
	// The bind port of the SFTP server.
	Port int `default:"2022" json:"bind_port" yaml:"bind_port"`
	// If set to true, no write actions will be allowed on the SFTP server.
	ReadOnly bool `default:"false" yaml:"read_only"`
	// The maximum number of connections a single user may have open at once, or
	// zero to use the default of 32.
	MaxConnectionsPerUser int `json:"-" yaml:"max_connections_per_user"`
	// The maximum number of connections from a single IP address, or IPv6 /64
	// network, that may be authenticating at once, or zero to use the default of
	// 16. Raise this if clients connect through a proxy, since they then all
	// appear to come from the address of the proxy.
	MaxAuthenticatingConnectionsPerIP int `json:"-" yaml:"max_authenticating_connections_per_ip"`

	// If set to true users won't be able to login using their password.
	KeyOnly bool `default:"false" yaml:"key_only"`

	// AllowConsoleShell permits interactive SSH (shell/PTY) access to the game console for anyone
	// who successfully authenticates on this listener. When false, the panel must include
	// "control.console" in SFTP validation permissions (file-only subusers cannot open a shell).
	AllowConsoleShell bool `default:"false" yaml:"allow_console_shell"`
}

type FastDLConfiguration struct {
	// Enabled controls whether FastDL is enabled. When enabled, nginx configuration
	// will be generated for servers that have FastDL enabled. Requires nginx to be installed.
	Enabled bool `default:"false" json:"enabled" yaml:"enabled"`

	// The bind port for the nginx FastDL server.
	Port int `default:"80" json:"bind_port" yaml:"bind_port"`

	// PublicHostname is the hostname clients use in sv_downloadurl (node FQDN).
	// When empty, falls back to extracting a host from PanelLocation (legacy).
	PublicHostname string `json:"public_hostname" yaml:"public_hostname"`

	// NginxConfigPath is the path where nginx config files will be written.
	// Defaults to /etc/nginx/sites-available/featherwings-fastdl
	NginxConfigPath string `default:"/etc/nginx/sites-available/featherwings-fastdl" json:"nginx_config_path" yaml:"nginx_config_path"`
}

// ApiConfiguration defines the configuration for the internal API that is
// exposed by the Wings webserver.
type ApiConfiguration struct {
	// The interface that the internal webserver should bind to.
	Host string `default:"0.0.0.0" yaml:"host"`

	// The port that the internal webserver should bind to.
	Port int `default:"8080" yaml:"port"`

	// Docs controls whether the auto-generated Swagger/OpenAPI documentation is served.
	Docs DocsConfiguration `yaml:"docs"`

	// SSL configuration for the daemon.
	Ssl struct {
		Enabled         bool   `json:"enabled" yaml:"enabled"`
		CertificateFile string `json:"cert" yaml:"cert"`
		KeyFile         string `json:"key" yaml:"key"`
	}

	// Determines if functionality for allowing remote download of files into server directories
	// is enabled on this instance. If set to "true" remote downloads will not be possible for
	// servers.
	DisableRemoteDownload bool `json:"-" yaml:"disable_remote_download"`

	// RemoteDownload contains configuration for server remote download functionality.

	// RemoteDownload defines settings specific to server remote file downloads.
	RemoteDownload struct {
		// MaxRedirects specifies the maximum number of HTTP redirects to follow during a remote file download. Defaults to 10.
		MaxRedirects int `default:"10" json:"max_redirects" yaml:"max_redirects"`
	} `json:"remote_download" yaml:"remote_download"`

	// RemoteDownloadAllowlist allows remote downloads of files into server directories to
	// connect to otherwise blocked private/internal destinations. Entries may be hostnames,
	// IP addresses, or CIDR ranges.
	RemoteDownloadAllowlist []string `json:"-" yaml:"remote_download_allowlist"`

	// The maximum size for files uploaded through the Panel in MiB.
	UploadLimit int64 `default:"100" json:"upload_limit" yaml:"upload_limit"`

	// A list of IP address of proxies that may send a X-Forwarded-For header to set the true clients IP
	TrustedProxies []string `json:"trusted_proxies" yaml:"trusted_proxies"`

	// If set to true, TLS certificate verification errors will be ignored when making
	// API calls to the Panel. This is useful for development environments with self-signed
	// certificates. The command line flag --ignore-certificate-errors takes precedence.
	IgnoreCertificateErrors bool `json:"ignore_certificate_errors" yaml:"ignore_certificate_errors"`
}

type DocsConfiguration struct {
	Enabled bool `default:"true" yaml:"enabled"`
}

// HostTerminalConfiguration defines settings for exposing a host shell.
type HostTerminalConfiguration struct {
	// Enabled toggles whether the host terminal websocket is available.
	Enabled bool `default:"true" yaml:"enabled"`

	// Shell specifies the shell executable to launch for terminal sessions.
	Shell string `default:"/bin/bash" yaml:"shell"`

	// DisabledCommands is a list of commands (full command or executable name) that cannot be executed.
	DisabledCommands []string `yaml:"disabled_commands"`
}

// RemoteQueryConfiguration defines the configuration settings for remote requests
// from Wings to the Panel.
type RemoteQueryConfiguration struct {
	// The amount of time in seconds that Wings should allow for a request to the Panel API
	// to complete. If this time passes the request will be marked as failed. If your requests
	// are taking longer than 30 seconds to complete it is likely a performance issue that
	// should be resolved on the Panel, and not something that should be resolved by upping this
	// number.
	Timeout int `default:"30" yaml:"timeout"`

	// The number of servers to load in a single request to the Panel API when booting the
	// Wings instance. A single request is initially made to the Panel to get this number
	// of servers, and then the pagination status is checked and additional requests are
	// fired off in parallel to request the remaining pages.
	//
	// It is not recommended to change this from the default as you will likely encounter
	// memory limits on your Panel instance. In the grand scheme of things 4 requests for
	// 50 servers is likely just as quick as two for 100 or one for 400, and will certainly
	// be less likely to cause performance issues on the Panel.
	BootServersPerPage int `default:"50" yaml:"boot_servers_per_page"`

	// CustomHeaders is a map of custom headers that will be included in all requests
	// made to the Panel API. This is useful for authentication with services like
	// Cloudflare Access using service tokens (e.g., CF-Access-Client-Id and CF-Access-Client-Secret).
	CustomHeaders map[string]string `yaml:"custom_headers"`
}

// UpdateConfiguration controls how binary updates are handled.
type UpdateConfiguration struct {
	// EnableURL controls whether URL driven self-updates are permitted.
	EnableURL bool `default:"true" yaml:"enable_url"`

	// AllowAPI controls whether the HTTP API may invoke self-updates.
	AllowAPI bool `default:"true" yaml:"allow_api"`

	// DisableChecksum skips checksum verification for all self-updates.
	DisableChecksum bool `default:"false" yaml:"disable_checksum"`

	// RestartCommand, when set, is executed after a successful self-update.
	RestartCommand string `default:"systemctl restart featherwings" yaml:"restart_command"`

	// RepoOwner defines the default GitHub repository owner used for self-updates.
	RepoOwner string `default:"mythicalltd" yaml:"repo_owner"`

	// RepoName defines the default GitHub repository name used for self-updates.
	RepoName string `default:"featherwings" yaml:"repo_name"`

	// GitHubBinaryTemplate defines the asset name template (supports {arch} placeholder).
	GitHubBinaryTemplate string `default:"wings_linux_{arch}" yaml:"github_binary_template"`

	// DefaultURL, when set, is used as the fallback direct download source for URL based updates.
	DefaultURL string `yaml:"default_url"`

	// DefaultSHA256 optionally provides a checksum for DefaultURL.
	DefaultSHA256 string `yaml:"default_sha256"`
}

// AllocationFirewallConfiguration controls the firewall rules derived from
// server allocations.
type AllocationFirewallConfiguration struct {
	// Enabled adds an ACCEPT rule for every port allocated to a server on this
	// node to the FEATHER-ALLOC chains, reached from Docker's DOCKER-USER chain.
	// The rules are removed again when an allocation goes away or this is
	// turned off. Rules never drop or reject traffic.
	Enabled bool `default:"false" json:"enabled" yaml:"enabled"`

	// Backend selects the firewall layer: auto or iptables. Other values are
	// reserved for later versions and leave no rules in place.
	Backend string `default:"auto" json:"backend" yaml:"backend"`
}

// NetworkPortReservation reserves an additional host listener from server allocations.
type NetworkPortReservation struct {
	Name string `json:"name" yaml:"name"`
	Address string `json:"address" yaml:"address"`
	Port int `json:"port" yaml:"port"`
	Protocol string `default:"tcp" json:"protocol" yaml:"protocol"`
	Owner string `json:"owner" yaml:"owner"`
}

// NetworkManagerConfiguration contains additional infrastructure listeners that
// must never be reassigned to a game server allocation.
type NetworkManagerConfiguration struct {
	ProtectedPorts []NetworkPortReservation `json:"protected_ports" yaml:"protected_ports"`
	DNS             NetworkManagerDNSConfiguration `json:"dns" yaml:"dns"`
}

// NetworkManagerDNSConfiguration configures an external DNS provider used by
// explicitly managed public DNS records. The API token is deliberately omitted
// from JSON serialization and is loaded from YAML/environment expansion.
type NetworkManagerDNSConfiguration struct {
	Provider string `json:"provider" yaml:"provider"`
	ZoneID   string `json:"zone_id" yaml:"zone_id"`
	APIToken string `json:"-" yaml:"api_token"`
}

// SystemConfiguration defines basic system configuration settings.
type SystemConfiguration struct {
	// CheckInstallExitCode marks a server installation as failed when the install
	// script exits with a non-zero code, or the container wait reports an error.
	// It is disabled by default to keep the historic behaviour, where every
	// installation that ran to completion was reported to the Panel as successful.
	CheckInstallExitCode bool `default:"false" json:"check_install_exit_code" yaml:"check_install_exit_code"`

	// AllocationFirewall accepts the ports allocated to the servers on this node
	// in the host firewall. Off by default.
	AllocationFirewall AllocationFirewallConfiguration `json:"allocation_firewall" yaml:"allocation_firewall"`

	// NetworkManager protects extra host listeners managed outside Wings.
	NetworkManager NetworkManagerConfiguration `json:"network_manager" yaml:"network_manager"`

	// The root directory where all of the featherpanel data is stored at.
	RootDirectory string `default:"/var/lib/featherpanel" json:"-" yaml:"root_directory"`

	// Directory where logs for server installations and other wings events are logged.
	LogDirectory string `default:"/var/log/featherpanel" json:"-" yaml:"log_directory"`

	// Directory where the server data is stored at.
	Data string `default:"/var/lib/featherpanel/volumes" json:"-" yaml:"data"`

	// Directory where server archives for transferring will be stored.
	ArchiveDirectory string `default:"/var/lib/featherpanel/archives" json:"-" yaml:"archive_directory"`

	// Directory where local backups will be stored on the machine.
	BackupDirectory string `default:"/var/lib/featherpanel/backups" json:"-" yaml:"backup_directory"`

	// Directory where whole-node Wings backups are stored (outside volumes so they
	// are not exposed over SFTP).
	NodeBackupDirectory string `default:"/var/lib/featherpanel/wings_backup" json:"-" yaml:"node_backup_directory"`

	// Directory where per-server file revision databases are stored.
	DiffsDirectory string `default:"/var/lib/featherpanel/diffs" json:"-" yaml:"diffs_directory"`

	// TmpDirectory specifies where temporary files for featherpanel installation processes
	// should be created. This supports environments running docker-in-docker.
	TmpDirectory string `default:"/tmp/featherpanel" json:"-" yaml:"tmp_directory"`

	// The user that should own all of the server files, and be used for containers.
	Username string `default:"featherpanel" yaml:"username"`

	// The timezone for this Wings instance. This is detected by Wings automatically if possible,
	// and falls back to UTC if not able to be detected. If you need to set this manually, that
	// can also be done.
	//
	// This timezone value is passed into all containers created by Wings.
	Timezone string `yaml:"timezone"`

	// Definitions for the user that gets created to ensure that we can quickly access
	// this information without constantly having to do a system lookup.
	User struct {
		// Rootless controls settings related to rootless container daemons.
		Rootless struct {
			// Enabled controls whether rootless containers are enabled.
			Enabled bool `yaml:"enabled" default:"false"`
			// ContainerUID controls the UID of the user inside the container.
			// This should likely be set to 0 so the container runs as the user
			// running Wings.
			ContainerUID int `yaml:"container_uid" default:"0"`
			// ContainerGID controls the GID of the user inside the container.
			// This should likely be set to 0 so the container runs as the user
			// running Wings.
			ContainerGID int `yaml:"container_gid" default:"0"`
		} `yaml:"rootless"`

		Uid int `yaml:"uid"`
		Gid int `yaml:"gid"`

		// Passwd controls whether generated passwd and group files are mounted
		// read-only in the container at /etc/passwd and /etc/group, so the
		// container user has a name and a group.
		Passwd     bool   `json:"mount_passwd" yaml:"mount_passwd" default:"true"`
		PasswdFile string `json:"passwd_file" yaml:"passwd_file" default:"/etc/featherpanel/passwd"`
		GroupFile  string `json:"group_file" yaml:"group_file" default:"/etc/featherpanel/group"`
	} `yaml:"user"`

	// MachineID controls the mounting of a generated `/etc/machine-id` file into containers started by Wings.
	MachineID struct {
		// Enable controls whether a generated machine-id file should be mounted
		// into containers.
		//
		// By default this option is enabled and Wings will mount an additional
		// machine-id file into containers.
		Enable bool `yaml:"enabled" default:"true"`

		// Directory is the directory on disk where the generated machine-id files will be stored.
		// This directory may be temporary as it will be re-created whenever Wings is started.
		//
		// This path **WILL** be both written to by Wings and mounted into containers created by
		// Wings. If you are running Wings itself in a container, this path will need to be mounted
		// into the Wings container as the exact path on the host, which should match the value
		// specified here. If you are using SELinux, you will need to make sure this file has the
		// correct SELinux context in order for containers to use it.
		Directory string `yaml:"directory" default:"/run/wings/machine-id"`
	} `yaml:"machine_id"`

	// The amount of time in seconds that can elapse before a server's disk space calculation is
	// considered stale and a re-check should occur. DANGER: setting this value too low can seriously
	// impact system performance and cause massive I/O bottlenecks and high CPU usage for the Wings
	// process.
	//
	// Set to 0 to disable disk checking entirely. This will always return 0 for the disk space used
	// by a server and should only be set in extreme scenarios where performance is critical and
	// disk usage is not a concern.
	DiskCheckInterval int64 `default:"150" yaml:"disk_check_interval"`

	// Quotas define is quota management is enabled on the Data directory
	Quotas struct {
		Enabled bool `json:"enabled" yaml:"enabled" default:"false"`
	} `json:"quotas" yaml:"quotas"`

	// ActivitySendInterval is the amount of time that should ellapse between aggregated server activity
	// being sent to the Panel. By default this will send activity collected over the last minute. Keep
	// in mind that only a fixed number of activity log entries, defined by ActivitySendCount, will be sent
	// in each run.
	ActivitySendInterval int `default:"60" yaml:"activity_send_interval"`

	// ActivitySendCount is the number of activity events to send per batch.
	ActivitySendCount int `default:"100" yaml:"activity_send_count"`

	// StatusSyncInterval is how often (in seconds) Wings re-reports each server's power state to the
	// Panel. This keeps the Panel database accurate if a transition push was missed (daemon restart,
	// temporary Panel outage, etc). Set to 0 to disable. Defaults to 300 (5 minutes).
	StatusSyncInterval int `default:"300" yaml:"status_sync_interval"`

	// If set to true, file ownership for a server will be synced to the Wings user when the
	// process is booted (recursive chown). On large trees this can still take noticeable time;
	// chown is skipped for files that already match the configured uid/gid. Set false if external
	// tools do not modify ownership, or use a dedicated repair action when needed.
	CheckPermissionsOnBoot bool `default:"true" yaml:"check_permissions_on_boot"`

	// If set to false Wings will not attempt to write a log rotate configuration to the disk
	// when it boots and one is not detected.
	EnableLogRotate bool `default:"true" yaml:"enable_log_rotate"`

	// The number of lines to send when a server connects to the websocket.
	WebsocketLogCount int `default:"150" yaml:"websocket_log_count"`

	// FileCollaboration controls real-time collaborative file editing over the
	// server websocket (Yjs CRDT), compatible with Calagopus-style clients.
	FileCollaboration FileCollaboration `yaml:"file_collaboration"`

	// FileHistory controls Calagopus-compatible file revision snapshots.
	FileHistory FileHistory `yaml:"file_history"`

	Sftp SftpConfiguration `yaml:"sftp"`

	FastDL FastDLConfiguration `yaml:"fastdl"`

	CrashDetection CrashDetection `yaml:"crash_detection"`

	// The ammount of lines the activity logs should log on server crash
	CrashActivityLogLines int `default:"2" yaml:"crash_detection_activity_lines"`

	// HostTerminal controls interactive shell access to the host over websockets.
	HostTerminal HostTerminalConfiguration `yaml:"host_terminal"`

	Backups Backups `yaml:"backups"`

	Transfers Transfers `yaml:"transfers"`

	OpenatMode string `default:"auto" yaml:"openat_mode"`

	// Updates controls runtime update capabilities.
	Updates UpdateConfiguration `yaml:"updates"`
}

type CrashDetection struct {
	// CrashDetectionEnabled sets if crash detection is enabled globally for all servers on this node.
	CrashDetectionEnabled bool `default:"true" yaml:"enabled"`

	// Determines if Wings should detect a server that stops with a normal exit code of
	// "0" as being crashed if the process stopped without any Wings interaction. E.g.
	// the user did not press the stop button, but the process stopped cleanly.
	DetectCleanExitAsCrash bool `default:"true" yaml:"detect_clean_exit_as_crash"`

	// Timeout specifies the timeout between crashes that will not cause the server
	// to be automatically restarted, this value is used to prevent servers from
	// becoming stuck in a boot-loop after multiple consecutive crashes.
	Timeout int `default:"60" json:"timeout"`

	// MaxRestarts specifies how many times a server may be automatically restarted
	// after a crash before Wings stops attempting to recover it. The counter resets
	// when the server is manually started. A value of 0 disables this limit.
	MaxRestarts int `default:"0" yaml:"max_restarts"`
}

type Backups struct {
	// WriteLimit imposes a Disk I/O write limit on backups to the disk, this affects all
	// backup drivers as the archiver must first write the file to the disk in order to
	// upload it to any external storage provider.
	//
	// If the value is less than 1, the write speed is unlimited,
	// if the value is greater than 0, the write speed is the value in MiB/s.
	//
	// Defaults to 0 (unlimited)
	WriteLimit int `default:"0" yaml:"write_limit"`

	// CompressionLevel determines how much backups created by wings should be compressed.
	//
	// "none" -> no compression will be applied
	// "best_speed" -> uses gzip level 1 for fast speed
	// "best_compression" -> uses gzip level 9 for minimal disk space useage
	//
	// Defaults to "best_speed" (level 1)
	CompressionLevel string `default:"best_speed" yaml:"compression_level"`

	// RestoreHostAllowlist allows backup restore downloads to connect to otherwise blocked
	// private/internal destinations. Entries may be hostnames, IP addresses, or CIDR ranges.
	RestoreHostAllowlist []string `yaml:"restore_host_allowlist"`

	// RemoveBackupsOnServerDelete deletes backups associated with a server when the server is deleted
	RemoveBackupsOnServerDelete bool `default:"true" yaml:"remove_backups_on_server_delete"`

	// PBS configures the optional Proxmox Backup Server destination. When enabled,
	// the panel may request adapter "pbs" so server files are streamed with
	// proxmox-backup-client (pxar) instead of writing local tar.gz archives.
	PBS PBSBackups `yaml:"pbs"`

	// Restic configures the optional "restic" adapter, which stores
	// deduplicated, incremental snapshots of server files in a restic
	// repository instead of writing local tar.gz archives.
	Restic ResticBackups `yaml:"restic"`

	// Kopia configures the optional "kopia" adapter, which stores deduplicated,
	// incremental snapshots of server files in a kopia repository.
	Kopia KopiaBackups `yaml:"kopia"`
}

// BackupRetention is an optional keep policy applied by the restic and kopia
// adapters after each snapshot of a server. When every value is zero nothing
// is expired by the daemon and the panel stays in charge of deleting backups.
type BackupRetention struct {
	KeepLast    int `json:"keep_last" yaml:"keep_last"`
	KeepHourly  int `json:"keep_hourly" yaml:"keep_hourly"`
	KeepDaily   int `json:"keep_daily" yaml:"keep_daily"`
	KeepWeekly  int `json:"keep_weekly" yaml:"keep_weekly"`
	KeepMonthly int `json:"keep_monthly" yaml:"keep_monthly"`
	KeepYearly  int `json:"keep_yearly" yaml:"keep_yearly"`
}

// Enabled reports whether any keep value is set.
func (r BackupRetention) Enabled() bool {
	return r.KeepLast > 0 || r.KeepHourly > 0 || r.KeepDaily > 0 || r.KeepWeekly > 0 || r.KeepMonthly > 0 || r.KeepYearly > 0
}

// ResticBackups holds the settings used by the "restic" backup adapter.
type ResticBackups struct {
	// Enabled marks this node as able to use restic as a backup destination.
	Enabled bool `default:"false" json:"enabled" yaml:"enabled"`

	// Binary is the restic executable path or name.
	Binary string `default:"restic" json:"binary" yaml:"binary"`

	// Repository is the restic repository, for example "/var/lib/featherpanel/restic",
	// "s3:s3.amazonaws.com/bucket/path", "b2:bucket:path", "sftp:user@host:/path"
	// or "rclone:remote:path". It is passed as RESTIC_REPOSITORY.
	Repository string `json:"repository" yaml:"repository"`

	// Password is the repository password (RESTIC_PASSWORD). PasswordFile
	// (RESTIC_PASSWORD_FILE) or PasswordEnv, the name of an environment variable
	// of the daemon holding the password, may be used instead.
	Password     string `json:"password" yaml:"password"`
	PasswordFile string `json:"password_file" yaml:"password_file"`
	PasswordEnv  string `json:"password_env" yaml:"password_env"`

	// Env holds extra environment variables for restic, such as
	// AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, B2_ACCOUNT_ID or B2_ACCOUNT_KEY.
	Env map[string]string `json:"env" yaml:"env"`

	// Host is the host name stored with each snapshot (--host).
	Host string `default:"featherwings" json:"host" yaml:"host"`

	// AutoInit initializes the repository when it does not exist yet.
	AutoInit bool `default:"true" json:"auto_init" yaml:"auto_init"`

	// Compression is passed as --compression (auto, off or max).
	Compression string `default:"auto" json:"compression" yaml:"compression"`

	// ReadConcurrency is passed as --read-concurrency when greater than zero.
	ReadConcurrency int `json:"read_concurrency" yaml:"read_concurrency"`

	// PackSize is passed as --pack-size (MiB) when greater than zero.
	PackSize int `json:"pack_size" yaml:"pack_size"`

	// Prune removes unreferenced data when snapshots are forgotten.
	Prune bool `default:"false" json:"prune" yaml:"prune"`

	// Retention is an optional keep policy applied per server after each backup.
	Retention BackupRetention `json:"retention" yaml:"retention"`
}

// KopiaBackups holds the settings used by the "kopia" backup adapter.
type KopiaBackups struct {
	// Enabled marks this node as able to use kopia as a backup destination.
	Enabled bool `default:"false" json:"enabled" yaml:"enabled"`

	// Binary is the kopia executable path or name.
	Binary string `default:"kopia" json:"binary" yaml:"binary"`

	// ConfigFile is the kopia repository connection file used by the daemon.
	// When empty, "kopia/repository.config" in the root directory is used.
	ConfigFile string `json:"config_file" yaml:"config_file"`

	// RepositoryType and RepositoryFlags describe the repository to connect to
	// when ConfigFile does not exist yet, e.g. "filesystem" with
	// ["--path=/var/lib/featherpanel/kopia"], or "s3" with
	// ["--bucket=backups", "--endpoint=s3.example.com"]. Every flag must start
	// with "--". Credentials belong in Env (AWS_SECRET_ACCESS_KEY, B2_KEY, ...).
	RepositoryType  string   `json:"repository_type" yaml:"repository_type"`
	RepositoryFlags []string `json:"repository_flags" yaml:"repository_flags"`

	// Password is the repository password (KOPIA_PASSWORD). PasswordEnv, the
	// name of an environment variable of the daemon holding it, may be used instead.
	Password    string `json:"password" yaml:"password"`
	PasswordEnv string `json:"password_env" yaml:"password_env"`

	// Env holds extra environment variables for kopia.
	Env map[string]string `json:"env" yaml:"env"`

	// AutoCreate creates the repository when connecting to it fails.
	AutoCreate bool `default:"true" json:"auto_create" yaml:"auto_create"`

	// Compression is the compression algorithm set in the policy of every
	// server directory, e.g. "zstd" or "s2-default". Empty keeps kopia's default.
	Compression string `json:"compression" yaml:"compression"`

	// Parallel is passed as --parallel to snapshot create when greater than zero.
	Parallel int `json:"parallel" yaml:"parallel"`

	// Retention is an optional keep policy set on every server directory. When
	// it is not set, snapshots are pinned so kopia never expires them itself.
	Retention BackupRetention `json:"retention" yaml:"retention"`
}

// PBSBackups holds Proxmox Backup Client settings used by the "pbs" backup adapter.
type PBSBackups struct {
	// Enabled marks this node as capable of using PBS as a backup destination.
	// The panel reads this via Wings config to choose adapter "pbs" automatically.
	Enabled bool `default:"false" json:"enabled" yaml:"enabled"`

	// Repository is the PBS repository string, e.g.
	// "backup@pbs!token@pbs.example.com:datastore".
	// Alternative component fields below may be used instead.
	Repository string `json:"repository" yaml:"repository"`

	// Server, Port, Datastore, and AuthID are optional alternatives to Repository.
	Server    string `json:"server" yaml:"server"`
	Port      int    `json:"port" yaml:"port"`
	Datastore string `json:"datastore" yaml:"datastore"`
	AuthID    string `json:"auth_id" yaml:"auth_id"`

	// Password is the PBS user password or API token secret (PBS_PASSWORD).
	Password string `json:"password" yaml:"password"`

	// Fingerprint is an optional TLS certificate pin (PBS_FINGERPRINT). Leave empty
	// when the PBS cert is issued by a trusted CA (e.g. Let's Encrypt / ACME) —
	// proxmox-backup-client does not require it then, and pinning breaks on renewal.
	// Set only for self-signed or otherwise untrusted certificates.
	Fingerprint string `json:"fingerprint" yaml:"fingerprint"`

	// Namespace is the PBS namespace for FeatherPanel backups (default "featherpanel").
	Namespace string `default:"featherpanel" json:"namespace" yaml:"namespace"`

	// Binary is the proxmox-backup-client executable path/name.
	Binary string `default:"proxmox-backup-client" json:"binary" yaml:"binary"`

	// ArchiveName is the pxar archive name inside each snapshot (without path).
	// Defaults to root.pxar so PBS file browser matches PVE CT backups (root.pxar.didx).
	ArchiveName string `default:"root.pxar" json:"archive_name" yaml:"archive_name"`

	// ChangeDetectionMode is passed to proxmox-backup-client (--change-detection-mode).
	// "metadata" is recommended so unchanged files are not re-read when possible.
	ChangeDetectionMode string `default:"metadata" json:"change_detection_mode" yaml:"change_detection_mode"`

	// KeyFile is an optional client-side encryption key file path.
	KeyFile string `json:"keyfile" yaml:"keyfile"`

	// EncryptionPassword unlocks KeyFile when set (PBS_ENCRYPTION_PASSWORD).
	EncryptionPassword string `json:"encryption_password" yaml:"encryption_password"`
}

// FileCollaboration configures Yjs-based collaborative file editing over
// the server websocket (Calagopus-compatible event names).
type FileCollaboration struct {
	// Enabled turns collaborative editing on or off for this node.
	Enabled bool `default:"true" json:"enabled" yaml:"enabled"`

	// FileSizeCap is the maximum file size in bytes that can be collaboratively edited.
	FileSizeCap uint64 `default:"1048576" json:"file_size_cap" yaml:"file_size_cap"`

	// MaxSessionsPerServer limits concurrent collab sessions (files) per server.
	MaxSessionsPerServer uint64 `default:"16" json:"max_sessions_per_server" yaml:"max_sessions_per_server"`

	// MaxSessionsPerConnection limits how many files one websocket may edit at once.
	MaxSessionsPerConnection uint64 `default:"8" json:"max_sessions_per_connection" yaml:"max_sessions_per_connection"`

	// MaxEditorsPerSession limits editor tabs for the same file on one connection.
	MaxEditorsPerSession uint64 `default:"32" json:"max_editors_per_session" yaml:"max_editors_per_session"`

	// MaxCursorsPerConnection limits awareness cursors tracked per connection.
	MaxCursorsPerConnection uint64 `default:"64" json:"max_cursors_per_connection" yaml:"max_cursors_per_connection"`

	// SessionGracePeriod is how long (seconds) an empty session is kept before teardown.
	SessionGracePeriod uint64 `default:"30" json:"session_grace_period" yaml:"session_grace_period"`
}

// FileHistory configures compressed, per-server file revision storage.
type FileHistory struct {
	Enabled             bool   `default:"true" yaml:"enabled"`
	ZstdLevel           int    `default:"3" yaml:"zstd_level"`
	AnchorInterval      uint64 `default:"4" yaml:"anchor_interval"`
	KeepChains          uint64 `default:"5" yaml:"keep_chains"`
	FileSizeCap         uint64 `default:"1048576" yaml:"file_size_cap"`
	PerFileDiskBudget   uint64 `default:"5242880" yaml:"per_file_disk_budget"`
	PerServerDiskBudget uint64 `default:"209715200" yaml:"per_server_disk_budget"`
	MaintenanceInterval uint64 `default:"3600" yaml:"maintenance_interval"`
}

type Transfers struct {
	// DownloadLimit imposes a Network I/O read limit when downloading a transfer archive.
	//
	// If the value is less than 1, the write speed is unlimited,
	// if the value is greater than 0, the write speed is the value in MiB/s.
	//
	// Defaults to 0 (unlimited)
	DownloadLimit int `default:"0" yaml:"download_limit"`

	// PerformChecksumChecks controls whether incoming transfer archives are validated
	// against the provided SHA-256 checksum.
	//
	// If set to false, the destination node will not enforce checksum verification –
	// the archive will be extracted as received and the checksum part (if present)
	// is ignored. This can be useful for trusted networks or debugging, but reduces
	// protection against corrupted or tampered archives.
	//
	// Defaults to false; set to true to enforce checksum validation.
	PerformChecksumChecks bool `default:"false" yaml:"perform_checksum_checks"`

	// StoragePool configures whether this node participates in a shared storage pool.
	StoragePool StoragePoolConfiguration `yaml:"storage_pool"`
}

type StoragePoolConfiguration struct {
	// Enabled signals that this node shares a common data volume with other nodes.
	Enabled bool `default:"false" yaml:"enabled"`

	// PoolName is a per-node identifier used to compare shared storage pool membership across nodes.
	PoolName string `yaml:"pool_name"`
}

type ConsoleThrottles struct {
	// Whether or not the throttler is enabled for this instance.
	Enabled bool `json:"enabled" yaml:"enabled" default:"true"`

	// The total number of lines that can be output in a given Period period before
	// a warning is triggered and counted against the server.
	Lines uint64 `json:"lines" yaml:"lines" default:"2000"`

	// The amount of time after which the number of lines processed is reset to 0. This runs in
	// a constant loop and is not affected by the current console output volumes. By default, this
	// will reset the processed line count back to 0 every 100ms.
	Period uint64 `json:"line_reset_interval" yaml:"line_reset_interval" default:"100"`
}

type Token struct {
	ID    string
	Token string
}

// SentryConfiguration configures error reporting to GlitchTip or any
// Sentry-compatible backend. Ships enabled with the FeatherPanel default DSN;
// operators can point dsn at their own project or set enabled: false.
type SentryConfiguration struct {
	// Enabled controls whether the SDK is initialized. When false, no events are sent.
	Enabled bool `default:"true" json:"enabled" yaml:"enabled"`

	// Dsn is the Sentry/GlitchTip project DSN. An empty value disables reporting
	// even when Enabled is true.
	Dsn string `default:"https://293bbc3bca1d4f7b92d27e04fdda3fa8@error.mythical.systems/4" json:"dsn" yaml:"dsn"`

	// Environment is attached to every event (for example production or staging).
	Environment string `default:"production" json:"environment" yaml:"environment"`

	// TracesSampleRate is the fraction of transactions sent (0.0–1.0).
	// Keep this low in production to limit storage on self-hosted GlitchTip.
	TracesSampleRate float64 `default:"0.01" json:"traces_sample_rate" yaml:"traces_sample_rate"`
}

type Configuration struct {
	Token Token `json:"-" yaml:"-"`

	// The location from which this configuration instance was instantiated.
	path string

	// Determines if wings should be running in debug mode. This value is ignored
	// if the debug flag is passed through the command line arguments.
	Debug bool

	// Determines if wings should run with minimal logging output. This value is
	// ignored if debug mode is enabled.
	Quiet bool

	AppName string `default:"FeatherPanel" json:"app_name" yaml:"app_name"`

	// A unique identifier for this node in the Panel.
	Uuid string

	// An identifier for the token which must be included in any requests to the panel
	// so that the token can be looked up correctly.
	AuthenticationTokenId string `json:"token_id" yaml:"token_id"`

	// The token used when performing operations. Requests to this instance must
	// validate against it.
	AuthenticationToken string `json:"token" yaml:"token"`

	Api    ApiConfiguration    `json:"api" yaml:"api"`
	System SystemConfiguration `json:"system" yaml:"system"`
	Docker DockerConfiguration `json:"docker" yaml:"docker"`

	// Sentry configures GlitchTip / Sentry-compatible error reporting.
	Sentry SentryConfiguration `json:"sentry" yaml:"sentry"`

	// Defines internal throttling configurations for server processes to prevent
	// someone from running an endless loop that spams data to logs.
	Throttles ConsoleThrottles

	// The location where the panel is running that this daemon should connect to
	// to collect data and send events.
	PanelLocation string                   `json:"-" yaml:"remote"`
	RemoteQuery   RemoteQueryConfiguration `json:"remote_query" yaml:"remote_query"`

	// AllowedMounts is a list of allowed host-system mount points.
	// This is required to have the "Server Mounts" feature work properly.
	AllowedMounts []string `json:"-" yaml:"allowed_mounts"`

	SearchRecursion SearchRecursion `yaml:"Search"`
	// BlockBaseDirMount indicates whether mounting to /home/container is blocked.
	// If true, mounting to /home/container is blocked.
	// If false, mounting to /home/container is allowed.
	BlockBaseDirMount bool `default:"true" json:"-" yaml:"BlockBaseDirMount"`

	// AllowedOrigins is a list of allowed request origins.
	// The Panel URL is automatically allowed, this is only needed for adding
	// additional origins.
	AllowedOrigins []string `json:"allowed_origins" yaml:"allowed_origins"`

	// AllowCORSPrivateNetwork sets the `Access-Control-Request-Private-Network` header which
	// allows client browsers to make requests to internal IP addresses over HTTP.  This setting
	// is only required by users running Wings without SSL certificates and using internal IP
	// addresses in order to connect. Most users should NOT enable this setting.
	AllowCORSPrivateNetwork bool `json:"allow_cors_private_network" yaml:"allow_cors_private_network"`

	// IgnorePanelConfigUpdates causes confiuration updates that are sent by the panel to be ignored.
	IgnorePanelConfigUpdates bool `json:"ignore_panel_config_updates" yaml:"ignore_panel_config_updates"`

	// Metrics controls the Prometheus metrics endpoint.
	Metrics MetricsConfiguration `json:"-" yaml:"metrics"`

	// Health controls the thresholds used by the readiness check.
	Health HealthConfiguration `json:"-" yaml:"health"`

	// FeatherProxy connects server containers to private networks managed by
	// the FeatherProxy agent running on this node.
	FeatherProxy FeatherProxyConfiguration `json:"featherproxy" yaml:"featherproxy"`
}

// FeatherProxyConfiguration points Wings at the local FeatherProxy agent.
type FeatherProxyConfiguration struct {
	// Enabled turns on the integration. Servers then get their private network
	// addresses, FEATHERPROXY_* variables and internal DNS when created.
	Enabled bool `default:"false" json:"enabled" yaml:"enabled"`

	// Url is the base URL of the agent's API.
	Url string `default:"http://127.0.0.1:8443" json:"url" yaml:"url"`

	// Token is the agent's API token. When empty it is read from ConfigFile.
	Token string `json:"-" yaml:"token"`

	// ConfigFile is the agent's configuration, read for its API token when
	// Token is empty.
	ConfigFile string `default:"/etc/featherproxy/config.yml" json:"config_file" yaml:"config_file"`

	// Timeout, in seconds, of a request to the agent.
	Timeout int `default:"5" json:"timeout" yaml:"timeout"`

	// Required makes a server fail to start when the agent cannot be reached.
	// Otherwise the server starts without its private networks.
	Required bool `default:"false" json:"required" yaml:"required"`
}

// MetricsConfiguration controls the Prometheus /metrics endpoint. It is off by
// default. The endpoint is never served on a public address without a bearer
// token or an IP allowlist.
type MetricsConfiguration struct {
	// Enabled turns on the /metrics endpoint.
	Enabled bool `default:"false" json:"enabled" yaml:"enabled"`

	// Host and Port give a separate listener for /metrics and the health
	// endpoints. When Port is 0, /metrics is served on the main API listener
	// instead and requires a token or an allowlist.
	Host string `default:"127.0.0.1" json:"host" yaml:"host"`
	Port int    `default:"0" json:"port" yaml:"port"`

	// Token, when set, must be sent as "Authorization: Bearer <token>".
	Token string `json:"-" yaml:"token"`

	// AllowedIPs, when set, limits access to these IP addresses or CIDR ranges.
	// When both Token and AllowedIPs are set, a request must pass both.
	AllowedIPs []string `json:"allowed_ips" yaml:"allowed_ips"`

	// PerServer exports CPU, memory, disk, network, state and uptime for every
	// server, labelled by server UUID.
	PerServer bool `default:"true" json:"per_server" yaml:"per_server"`
}

// HealthConfiguration controls the thresholds of the /health/ready check.
type HealthConfiguration struct {
	// MinFreeDiskMb is the free space, in MiB, the server data directory must
	// have for the node to be ready.
	MinFreeDiskMb int64 `default:"1024" json:"min_free_disk_mb" yaml:"min_free_disk_mb"`

	// PanelContactMaxAge is how long, in seconds, a successful Panel request
	// counts as proof the Panel is reachable before it is probed again.
	PanelContactMaxAge int `default:"300" json:"panel_contact_max_age" yaml:"panel_contact_max_age"`
}

// PanelConfiguration contains the only configuration values the Panel is allowed
// to set on a node. Everything else in the configuration controls how Wings itself
// runs on the host and must only be changed by the node operator.
type PanelConfiguration struct {
	Debug   bool   `json:"debug"`
	Uuid    string `json:"uuid"`
	TokenId string `json:"token_id"`
	Token   string `json:"token"`
	Api     struct {
		Host string `json:"host"`
		Port int    `json:"port"`
		Ssl  struct {
			Enabled         bool   `json:"enabled"`
			CertificateFile string `json:"cert"`
			KeyFile         string `json:"key"`
		} `json:"ssl"`
		UploadLimit int64 `json:"upload_limit"`
	} `json:"api"`
	System struct {
		Sftp struct {
			Port int `json:"bind_port"`
		} `json:"sftp"`
	} `json:"system"`
}

// PanelConfiguration returns the values in the configuration that the Panel is
// allowed to set.
func (c *Configuration) PanelConfiguration() PanelConfiguration {
	var p PanelConfiguration
	p.Debug = c.Debug
	p.Uuid = c.Uuid
	p.TokenId = c.AuthenticationTokenId
	p.Token = c.AuthenticationToken
	p.Api.Host = c.Api.Host
	p.Api.Port = c.Api.Port
	p.Api.Ssl.Enabled = c.Api.Ssl.Enabled
	p.Api.Ssl.CertificateFile = c.Api.Ssl.CertificateFile
	p.Api.Ssl.KeyFile = c.Api.Ssl.KeyFile
	p.Api.UploadLimit = c.Api.UploadLimit
	p.System.Sftp.Port = c.System.Sftp.Port
	return p
}

// ApplyPanelConfiguration sets the values in the configuration that the Panel is
// allowed to set.
func (c *Configuration) ApplyPanelConfiguration(p PanelConfiguration) {
	c.Debug = p.Debug
	c.Uuid = p.Uuid
	c.AuthenticationTokenId = p.TokenId
	c.AuthenticationToken = p.Token
	c.Api.Host = p.Api.Host
	c.Api.Port = p.Api.Port
	c.Api.Ssl.Enabled = p.Api.Ssl.Enabled
	c.Api.Ssl.CertificateFile = p.Api.Ssl.CertificateFile
	c.Api.Ssl.KeyFile = p.Api.Ssl.KeyFile
	c.Api.UploadLimit = p.Api.UploadLimit
	c.System.Sftp.Port = p.System.Sftp.Port
}

// SearchRecursion holds the configuration for directory search recursion settings.
type SearchRecursion struct {
	// BlacklistedDirs is a list of directory names that should be excluded from the recursion.
	BlacklistedDirs []string `default:"[\"node_modules\", \".git\", \".wine\", \"appcache\", \"depotcache\", \"vendor\"]" yaml:"blacklisted_dirs" json:"blacklisted_dirs"`

	// MaxRecursionDepth specifies the maximum depth for directory recursion.
	MaxRecursionDepth int `default:"8" yaml:"max_recursion_depth" json:"max_recursion_depth"`
}

// NewAtPath creates a new struct and set the path where it should be stored.
// This function does not modify the currently stored global configuration.
func NewAtPath(path string) (*Configuration, error) {
	var c Configuration
	// Configures the default values for many of the configuration options present
	// in the structs. Values set in the configuration file take priority over the
	// default values.
	if err := defaults.Set(&c); err != nil {
		return nil, err
	}
	// Track the location where we created this configuration.
	c.path = path
	return &c, nil
}

// Set the global configuration instance. This is a blocking operation such that
// anything trying to set a different configuration value, or read the configuration
// will be paused until it is complete.
func Set(c *Configuration) {
	mu.Lock()
	defer mu.Unlock()
	token := c.Token.Token
	if token == "" {
		c.Token.Token = c.AuthenticationToken
		token = c.Token.Token
	}
	if _config == nil || _config.Token.Token != token {
		_jwtAlgo = jwt.NewHS256([]byte(token))
	}
	_config = c
}

// ResolveToken populates the derived Token field, preferring values pinned
// through the environment over those in the configuration itself.
//
// Set remote when the values came from the Panel. Local values may use
// "file://" or "$VAR" indirection; expanding one sent over the network would
// leak files and environment variables back out through the token we attach to
// every request. Environment overrides must already match remote values so a
// configuration update cannot leave Wings and the Panel using different keys.
func (c *Configuration) ResolveToken(remote bool) error {
	resolve := func(name, env, local string) (string, error) {
		if remote && (strings.Contains(local, "$") || strings.HasPrefix(local, "file://")) {
			return "", fmt.Errorf("config: remote %s cannot use token indirection", name)
		}
		if env != "" {
			value, err := Expand(env)
			if err != nil {
				return "", err
			}
			if remote && value != local {
				return "", fmt.Errorf("config: remote %s does not match environment override", name)
			}
			return value, nil
		}
		if remote {
			return local, nil
		}
		return Expand(local)
	}

	var err error
	if c.Token.ID, err = resolve("token ID", os.Getenv("WINGS_TOKEN_ID"), c.AuthenticationTokenId); err != nil {
		return err
	}
	if c.Token.Token, err = resolve("token", os.Getenv("WINGS_TOKEN"), c.AuthenticationToken); err != nil {
		return err
	}
	return nil
}

// SetDebugViaFlag tracks if the application is running in debug mode because of
// a command line flag argument. If so we do not want to store that configuration
// change to the disk.
func SetDebugViaFlag(d bool) {
	mu.Lock()
	defer mu.Unlock()
	_config.Debug = d
	_debugViaFlag = d
}

// Get returns the global configuration instance. This is a thread-safe operation
// that will block if the configuration is presently being modified.
//
// Be aware that you CANNOT make modifications to the currently stored configuration
// by modifying the struct returned by this function. The only way to make
// modifications is by using the Update() function and passing data through in
// the callback.
// IsInitialized reports whether the process-wide configuration has been loaded.
func IsInitialized() bool {
	mu.RLock()
	defer mu.RUnlock()
	return _config != nil
}

func Get() *Configuration {
	mu.RLock()
	// Create a copy of the struct so that all modifications made beyond this
	// point are immutable.
	//goland:noinspection GoVetCopyLock
	c := *_config
	mu.RUnlock()
	return &c
}

// Update performs an in-situ update of the global configuration object using
// a thread-safe mutex lock. This is the correct way to make modifications to
// the global configuration.
func Update(callback func(c *Configuration)) {
	mu.Lock()
	defer mu.Unlock()
	callback(_config)
}

// GetJwtAlgorithm returns the in-memory JWT algorithm.
func GetJwtAlgorithm() *jwt.HMACSHA {
	mu.RLock()
	defer mu.RUnlock()
	return _jwtAlgo
}

// Path returns the file path where this configuration is stored.
func (c *Configuration) Path() string {
	return c.path
}

// WriteToDisk writes the configuration to the disk. This is a thread safe operation
// and will only allow one write at a time. Additional calls while writing are
// queued up.
func WriteToDisk(c *Configuration) error {
	_writeLock.Lock()
	defer _writeLock.Unlock()

	//goland:noinspection GoVetCopyLock
	ccopy := *c
	// If debugging is set with the flag, don't save that to the configuration file,
	// otherwise you'll always end up in debug mode.
	if _debugViaFlag {
		ccopy.Debug = false
	}
	if c.path == "" {
		return errors.New("cannot write configuration, no path defined in struct")
	}
	b, err := yaml.Marshal(&ccopy)
	if err != nil {
		return err
	}
	if err := os.WriteFile(c.path, b, 0o600); err != nil {
		return err
	}
	return nil
}

// EnsureFeatherUser ensures that the FeatherPanel core user exists on the
// system. This user will be the owner of all data in the root data directory
// and is used as the user within containers. If files are not owned by this
// user there will be issues with permissions on Docker mount points.
//
// This function IS NOT thread safe and should only be called in the main thread
// when the application is booting.
func EnsureFeatherUser() error {
	sysName, err := getSystemName()
	if err != nil {
		return err
	}

	// macOS doesn't have useradd, use the current user like rootless mode.
	if sysName == "darwin" {
		u, err := user.Current()
		if err != nil {
			return err
		}
		_config.System.Username = u.Username
		_config.System.User.Uid = system.MustInt(u.Uid)
		_config.System.User.Gid = system.MustInt(u.Gid)
		return nil
	}

	// Our way of detecting if wings is running inside of Docker.
	if sysName == "distroless" {
		_config.System.Username = system.FirstNotEmpty(os.Getenv("WINGS_USERNAME"), "featherpanel")
		_config.System.User.Uid = system.MustInt(system.FirstNotEmpty(os.Getenv("WINGS_UID"), "988"))
		_config.System.User.Gid = system.MustInt(system.FirstNotEmpty(os.Getenv("WINGS_GID"), "988"))
		return nil
	}

	if _config.System.User.Rootless.Enabled {
		log.Info("rootless mode is enabled, skipping user creation...")
		u, err := user.Current()
		if err != nil {
			return err
		}
		_config.System.Username = u.Username
		_config.System.User.Uid = system.MustInt(u.Uid)
		_config.System.User.Gid = system.MustInt(u.Gid)
		return nil
	}

	log.WithField("username", _config.System.Username).Info("checking for feather system user")
	u, err := user.Lookup(_config.System.Username)
	// If an error is returned but it isn't the unknown user error just abort
	// the process entirely. If we did find a user, return it immediately.
	if err != nil {
		if _, ok := err.(user.UnknownUserError); !ok {
			return err
		}
	} else {
		_config.System.User.Uid = system.MustInt(u.Uid)
		_config.System.User.Gid = system.MustInt(u.Gid)
		return nil
	}

	command := fmt.Sprintf("useradd --system --no-create-home --shell /usr/sbin/nologin %s", _config.System.Username)
	// Alpine Linux is the only OS we currently support that doesn't work with the useradd
	// command, so in those cases we just modify the command a bit to work as expected.
	if strings.HasPrefix(sysName, "alpine") {
		command = fmt.Sprintf("adduser -S -D -H -G %[1]s -s /sbin/nologin %[1]s", _config.System.Username)
		// We have to create the group first on Alpine, so do that here before continuing on
		// to the user creation process.
		if _, err := exec.Command("addgroup", "-S", _config.System.Username).Output(); err != nil { //nolint:gosec // no shell; username comes from the operator's config
			return err
		}
	}

	split := strings.Split(command, " ")
	if _, err := exec.Command(split[0], split[1:]...).Output(); err != nil { //nolint:gosec // no shell; username comes from the operator's config
		return err
	}
	u, err = user.Lookup(_config.System.Username)
	if err != nil {
		return err
	}
	_config.System.User.Uid = system.MustInt(u.Uid)
	_config.System.User.Gid = system.MustInt(u.Gid)
	return nil
}

// FromFile reads the configuration from the provided file and stores it in the
// global singleton for this instance.
func FromFile(path string) error {
	b, err := os.ReadFile(path) //nolint:gosec // the configuration file chosen by the operator
	if err != nil {
		return err
	}
	c, err := NewAtPath(path)
	if err != nil {
		return err
	}

	// Check if enable_native_kvm was explicitly set in the YAML
	var rawConfig map[string]interface{}
	explicitlySet := false
	if err := yaml.Unmarshal(b, &rawConfig); err == nil {
		if dockerConfig, ok := rawConfig["docker"].(map[interface{}]interface{}); ok {
			if _, exists := dockerConfig["enable_native_kvm"]; exists {
				explicitlySet = true
			}
		}
	}

	if err := yaml.Unmarshal(b, c); err != nil {
		return err
	}

	if err := c.ResolveToken(false); err != nil {
		return err
	}

	// Set default for EnableNativeKVM based on KVM availability if not explicitly set.
	// Default is true if KVM is available on the host, otherwise false.
	if !explicitlySet {
		c.Docker.EnableNativeKVM = IsKVMAvailable()
	}

	// Store this configuration in the global state.
	Set(c)
	return nil
}

// ConfigureDirectories ensures that all the system directories exist on the
// system. These directories are created so that only the owner can read the data,
// and no other users.
//
// This function IS NOT thread-safe.
func ConfigureDirectories() error {
	root := _config.System.RootDirectory
	log.WithField("path", root).Debug("ensuring root data directory exists")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}

	// There are a non-trivial number of users out there whose data directories are actually a
	// symlink to another location on the disk. If we do not resolve that final destination at this
	// point things will appear to work, but endless errors will be encountered when we try to
	// verify accessed paths since they will all end up resolving outside the expected data directory.
	//
	// For the sake of automating away as much of this as possible, see if the data directory is a
	// symlink, and if so resolve to its final real path, and then update the configuration to use
	// that.
	if d, err := filepath.EvalSymlinks(_config.System.Data); err != nil {
		if !os.IsNotExist(err) {
			return err
		}
	} else if d != _config.System.Data {
		_config.System.Data = d
	}

	log.WithField("path", _config.System.Data).Debug("ensuring server data directory exists")
	if err := os.MkdirAll(_config.System.Data, 0o700); err != nil {
		return err
	}

	log.WithField("path", _config.System.TmpDirectory).Debug("ensuring temporary data directory exists")
	if err := os.MkdirAll(_config.System.TmpDirectory, 0o700); err != nil {
		return err
	}

	log.WithField("path", _config.System.ArchiveDirectory).Debug("ensuring archive data directory exists")
	if err := os.MkdirAll(_config.System.ArchiveDirectory, 0o700); err != nil {
		return err
	}

	log.WithField("path", _config.System.BackupDirectory).Debug("ensuring backup data directory exists")
	if err := os.MkdirAll(_config.System.BackupDirectory, 0o700); err != nil {
		return err
	}

	log.WithField("path", _config.System.NodeBackupDirectory).Debug("ensuring node backup directory exists")
	if err := os.MkdirAll(_config.System.NodeBackupDirectory, 0o700); err != nil {
		return err
	}

	log.WithField("path", _config.System.DiffsDirectory).Debug("ensuring file history data directory exists")
	if err := os.MkdirAll(_config.System.DiffsDirectory, 0o700); err != nil {
		return err
	}

	if _config.System.MachineID.Enable {
		log.WithField("path", _config.System.MachineID.Directory).Debug("ensuring machine-id directory exists")
		if err := os.MkdirAll(_config.System.MachineID.Directory, 0o755); err != nil { //nolint:gosec // files in here are mounted into containers
			return err
		}
	}

	return nil
}

// PasswdFileContents returns the passwd entry for the container user.
func PasswdFileContents(uid, gid int) string {
	return fmt.Sprintf("container:x:%d:%d::/home/container:/usr/sbin/nologin\n", uid, gid)
}

// GroupFileContents returns the group entry for the container user's group.
func GroupFileContents(gid int) string {
	return fmt.Sprintf("container:x:%d:container\n", gid)
}

// ConfigurePasswd writes the passwd and group files that are mounted into
// server containers at /etc/passwd and /etc/group. Nothing is written when
// system.user.mount_passwd is disabled.
//
// This function IS NOT thread-safe.
func ConfigurePasswd() error {
	u := _config.System.User
	if !u.Passwd {
		return nil
	}
	// Containers run as the configured container user in rootless mode, not as
	// the host user Wings runs as, so the entries must use those IDs.
	uid, gid := u.Uid, u.Gid
	if u.Rootless.Enabled {
		uid, gid = u.Rootless.ContainerUID, u.Rootless.ContainerGID
	}
	files := []struct{ path, contents string }{
		{u.PasswdFile, PasswdFileContents(uid, gid)},
		{u.GroupFile, GroupFileContents(gid)},
	}
	for _, f := range files {
		if f.path == "" {
			continue
		}
		log.WithField("filepath", f.path).Debug("ensuring container user file exists")
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil { //nolint:gosec // mounted read-only into containers
			return errors.Wrapf(err, "config: could not create directory for %s", f.path)
		}
		if err := os.WriteFile(f.path, []byte(f.contents), 0o644); err != nil { //nolint:gosec // mounted read-only into containers
			return errors.Wrapf(err, "config: could not write %s", f.path)
		}
	}
	return nil
}

// EnableLogRotation writes a logrotate file for wings to the system logrotate
// configuration directory if one exists and a logrotate file is not found. This
// allows us to basically automate away the log rotation for most installs, but
// also enable users to make modifications on their own.
//
// This function IS NOT thread-safe.
func EnableLogRotation() error {
	if !_config.System.EnableLogRotate {
		log.Info("skipping log rotate configuration, disabled in wings config file")
		return nil
	}

	if st, err := os.Stat("/etc/logrotate.d"); err != nil && !os.IsNotExist(err) {
		return err
	} else if (err != nil && os.IsNotExist(err)) || !st.IsDir() {
		return nil
	}
	if _, err := os.Stat("/etc/logrotate.d/wings"); err == nil || !os.IsNotExist(err) {
		return err
	}

	log.Info("no log rotation configuration found: adding file now")
	// If we've gotten to this point it means the logrotate directory exists on the system
	// but there is not a file for wings already. In that case, let us write a new file to
	// it so files can be rotated easily.
	f, err := os.Create("/etc/logrotate.d/wings")
	if err != nil {
		return err
	}
	defer f.Close()

	t, err := template.New("logrotate").Parse(`{{.LogDirectory}}/wings.log {
    size 10M
    compress
    delaycompress
    dateext
    maxage 7
    missingok
    notifempty
    postrotate
        /usr/bin/systemctl kill -s HUP wings.service >/dev/null 2>&1 || true
    endscript
}`)
	if err != nil {
		return err
	}

	return errors.Wrap(t.Execute(f, _config.System), "config: failed to write logrotate to disk")
}

// GetStatesPath returns the location of the JSON file that tracks server states.
func (sc *SystemConfiguration) GetStatesPath() string {
	return path.Join(sc.RootDirectory, "/states.json")
}

// IsKVMAvailable checks if KVM is available on the host system by checking
// if /dev/kvm exists and is accessible.
func IsKVMAvailable() bool {
	// Check if /dev/kvm exists
	if _, err := os.Stat("/dev/kvm"); err != nil {
		if os.IsNotExist(err) {
			log.Debug("/dev/kvm not found: KVM is not available on this system")
			return false
		}
		// Other errors from Stat (e.g., permission issues checking the file)
		log.WithError(err).Warn("/dev/kvm stat failed: unexpected error, assuming KVM not available")
		return false
	}

	// Try to open the device to verify it's actually accessible
	file, err := os.Open("/dev/kvm")
	if err != nil {
		if os.IsPermission(err) {
			// KVM device exists but we don't have permission to access it
			// Return true since KVM is present, just not accessible to this process
			log.Info("/dev/kvm permission denied: KVM is present but not accessible to this process")
			return true
		}
		if os.IsNotExist(err) {
			// Shouldn't happen if Stat succeeded, but handle it anyway
			log.Debug("/dev/kvm not found: KVM is not available on this system")
			return false
		}
		// Other unexpected errors
		log.WithError(err).Warn("/dev/kvm open failed: unexpected error, assuming KVM not available")
		return false
	}
	defer file.Close()

	log.Debug("/dev/kvm is available and accessible")
	return true
}

// ConfigureTimezone sets the timezone data for the configuration if it is
// currently missing. If a value has been set, this functionality will only run
// to validate that the timezone being used is valid.
//
// This function IS NOT thread-safe.
func ConfigureTimezone() error {
	tz := os.Getenv("TZ")
	if _config.System.Timezone == "" && tz != "" {
		_config.System.Timezone = tz
	}
	if _config.System.Timezone == "" {
		b, err := os.ReadFile("/etc/timezone")
		if err != nil {
			if !os.IsNotExist(err) {
				return errors.WithMessage(err, "config: failed to open timezone file")
			}

			_config.System.Timezone = "UTC"
			ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
			defer cancel()
			// Okay, file isn't found on this OS, we will try using timedatectl to handle this. If this
			// command fails, exit, but if it returns a value use that. If no value is returned we will
			// fall through to UTC to get Wings booted at least.
			out, err := exec.CommandContext(ctx, "timedatectl").Output()
			if err != nil {
				log.WithField("error", err).Warn("failed to execute \"timedatectl\" to determine system timezone, falling back to UTC")
				return nil
			}

			r := regexp.MustCompile(`Time zone: ([\w/]+)`)
			matches := r.FindSubmatch(out)
			if len(matches) != 2 || string(matches[1]) == "" {
				log.Warn("failed to parse timezone from \"timedatectl\" output, falling back to UTC")
				return nil
			}
			_config.System.Timezone = string(matches[1])
		} else {
			_config.System.Timezone = string(b)
		}
	}

	_config.System.Timezone = regexp.MustCompile(`(?i)[^a-z_/]+`).ReplaceAllString(_config.System.Timezone, "")
	_, err := time.LoadLocation(_config.System.Timezone)

	return errors.WithMessage(err, fmt.Sprintf("the supplied timezone %s is invalid", _config.System.Timezone))
}

// Gets the system release name.
func getSystemName() (string, error) {
	if runtime.GOOS == "darwin" {
		return "darwin", nil
	}
	// use osrelease to get release version and ID
	release, err := osrelease.Read()
	if err != nil {
		return "", err
	}
	return release["ID"], nil
}

// Expand expands an input string by calling [os.ExpandEnv] to expand all
// environment variables, then checks if the value is prefixed with `file://`
// to support reading the value from a file.
//
// NOTE: the order of expanding environment variables first then checking if
// the value references a file is important. This behaviour allows a user to
// pass a value like `file://${CREDENTIALS_DIRECTORY}/token` to allow us to
// work with credentials loaded by systemd's `LoadCredential` (or `LoadCredentialEncrypted`)
// options without the user needing to assume the path of `CREDENTIALS_DIRECTORY`
// or use a preStart script to read the files for us.
func Expand(v string) (string, error) {
	// Expand environment variables within the string.
	//
	// NOTE: this may cause issues if the string contains `$` and doesn't intend
	// on getting expanded, however we are using this for our tokens which are
	// all alphanumeric characters only.
	v = os.ExpandEnv(v)

	// Handle files.
	const filePrefix = "file://"
	if strings.HasPrefix(v, filePrefix) {
		p := v[len(filePrefix):]

		b, err := os.ReadFile(p) //nolint:gosec // file:// values come from the operator's config
		if err != nil {
			return "", err
		}
		v = string(bytes.TrimRight(bytes.TrimRight(b, "\r"), "\n"))
	}

	return v, nil
}
