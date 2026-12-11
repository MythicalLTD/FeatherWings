package backup

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // stable companion value, see Checksum
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

const (
	// KopiaAdapter stores deduplicated snapshots in a kopia repository.
	KopiaAdapter AdapterType = "kopia"
	// KopiaChecksumType is reported to the panel; the checksum is the snapshot ID.
	KopiaChecksumType = "kopia"

	// kopiaPin keeps snapshots from being expired by kopia's own retention.
	kopiaPin = "featherpanel"
	// kopiaRulesPerCall limits the number of ignore rules set per policy call.
	kopiaRulesPerCall = 500
)

var kopiaEnvKeys = []string{"KOPIA_PASSWORD", "KOPIA_CONFIG_PATH"}

// KopiaBackup creates and restores server backups with kopia. Snapshots are
// tagged with the server UUID and the panel backup UUID.
type KopiaBackup struct {
	Backup
	snapshotID string
	size       int64
	filter     RestoreFilter
}

var (
	_ BackupInterface = (*KopiaBackup)(nil)
	_ RestoreFilterer = (*KopiaBackup)(nil)
	_ Exporter        = (*KopiaBackup)(nil)
)

// NewKopia returns a kopia backup adapter for the backup uuid of server suuid.
func NewKopia(client remote.Client, uuid string, suuid string, ignore string) *KopiaBackup {
	return &KopiaBackup{Backup: Backup{
		client:     client,
		Uuid:       uuid,
		ServerUuid: suuid,
		Ignore:     ignore,
		adapter:    KopiaAdapter,
	}}
}

// LocateKopia finds the snapshot of an existing backup. It returns an error
// wrapping os.ErrNotExist when the repository holds no such snapshot.
func LocateKopia(ctx context.Context, client remote.Client, uuid string, suuid string) (*KopiaBackup, error) {
	b := NewKopia(client, uuid, suuid, "")
	if err := b.validateIdentifier(); err != nil {
		return nil, err
	}
	snaps, err := b.snapshots(ctx, true, false)
	if err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		return nil, errors.WithStack(os.ErrNotExist)
	}
	newest := snaps[len(snaps)-1]
	b.snapshotID = newest.ID
	b.size = newest.size()
	return b, nil
}

// KopiaAvailable reports whether the kopia adapter is enabled, configured and
// its binary can be found.
func KopiaAvailable() bool {
	cfg, err := kopiaConfig()
	if err != nil || !cfg.Enabled {
		return false
	}
	_, err = exec.LookPath(cfg.Binary)
	return err == nil
}

// WithLogContext attaches additional context to the log output for this backup.
func (b *KopiaBackup) WithLogContext(c map[string]interface{}) { b.logContext = c }

// SetRestoreFilter sets the filter applied to entries while restoring.
func (b *KopiaBackup) SetRestoreFilter(f RestoreFilter) { b.filter = f }

// Path returns an empty string, kopia backups are not stored as local files.
func (b *KopiaBackup) Path() string { return "" }

// SnapshotID returns the kopia snapshot ID once it is known.
func (b *KopiaBackup) SnapshotID() string { return b.snapshotID }

// Size returns the number of bytes stored in the snapshot.
func (b *KopiaBackup) Size() (int64, error) {
	if b.snapshotID == "" {
		return 0, errors.New("backup: kopia snapshot not resolved")
	}
	return b.size, nil
}

// Checksum returns the SHA1 of the snapshot ID. Details reports the snapshot
// ID itself with checksum type "kopia".
func (b *KopiaBackup) Checksum() ([]byte, error) {
	if b.snapshotID == "" {
		return nil, errors.New("backup: kopia snapshot not resolved")
	}
	sum := sha1.Sum([]byte(b.snapshotID)) //nolint:gosec // identifier companion, not integrity
	return sum[:], nil
}

// Details returns the snapshot ID and size for the panel.
func (b *KopiaBackup) Details(_ context.Context, parts []remote.BackupPart) (*ArchiveDetails, error) {
	if b.snapshotID == "" {
		return nil, errors.New("backup: kopia snapshot not resolved")
	}
	return &ArchiveDetails{
		Checksum:     b.snapshotID,
		ChecksumType: KopiaChecksumType,
		Size:         b.size,
		Parts:        parts,
	}, nil
}

type kopiaSnapshot struct {
	ID        string            `json:"id"`
	StartTime time.Time         `json:"startTime"`
	Tags      map[string]string `json:"tags"`
	Pins      []string          `json:"pins"`
	Stats     *struct {
		TotalSize int64 `json:"totalSize"`
	} `json:"stats"`
	RootEntry *struct {
		Summ *struct {
			Size int64 `json:"size"`
		} `json:"summ"`
	} `json:"rootEntry"`
	IncompleteReason string `json:"incomplete"`
}

func (s kopiaSnapshot) size() int64 {
	if s.Stats != nil && s.Stats.TotalSize > 0 {
		return s.Stats.TotalSize
	}
	if s.RootEntry != nil && s.RootEntry.Summ != nil {
		return s.RootEntry.Summ.Size
	}
	return 0
}

func (s kopiaSnapshot) tag(key string) string {
	if v, ok := s.Tags["tag:"+key]; ok {
		return v
	}
	return s.Tags[key]
}

// Generate creates a snapshot of the server directory. Entries matching the
// ignore list or the egg denylist are excluded through the policy of the
// server directory, the backup tool is interrupted when ctx is canceled, and
// the snapshot ID and size are reported.
func (b *KopiaBackup) Generate(ctx context.Context, fsys *filesystem.Filesystem, ignore string) (*ArchiveDetails, error) {
	if err := b.validateIdentifier(); err != nil {
		return nil, err
	}
	cfg, err := kopiaConfig()
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return nil, errors.New("backup: kopia adapter is not enabled in the Wings config (system.backups.kopia.enabled)")
	}
	if _, err := exec.LookPath(cfg.Binary); err != nil {
		return nil, errors.Wrap(err, "backup: kopia binary not found")
	}
	root := fsys.Path()
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return nil, errors.New("backup: server data directory is not accessible for kopia backup")
	}
	if err := b.ensureConnected(ctx, cfg); err != nil {
		return nil, err
	}

	sel, err := fsys.SelectBackupEntries(ctx, ignore)
	if err != nil {
		return nil, errors.WrapIf(err, "backup: failed to select files for kopia backup")
	}
	if err := b.applyPolicy(ctx, cfg, root, sel.Excluded); err != nil {
		return nil, err
	}

	args := []string{"snapshot", "create", root, "--json",
		"--tags=" + snapshotServerTagPrefix + b.ServerId(),
		"--tags=" + snapshotBackupTagPrefix + b.Identifier(),
		"--description=FeatherPanel backup " + b.Identifier(),
	}
	if !cfg.Retention.Enabled() {
		args = append(args, "--pin="+kopiaPin)
	}
	if cfg.Parallel > 0 {
		args = append(args, fmt.Sprintf("--parallel=%d", cfg.Parallel))
	}

	b.log().WithFields(log.Fields{"root": root, "excluded": len(sel.Excluded)}).Info("creating kopia snapshot for server")
	out, stderr, err := b.run(ctx, cfg, nil, args...)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errors.WithStack(ctx.Err())
		}
		return nil, errors.Wrap(err, "backup: kopia snapshot failed: "+stderr)
	}
	snap, err := parseKopiaSnapshot(out)
	if err != nil {
		return nil, err
	}
	b.snapshotID = snap.ID
	b.size = snap.size()

	b.log().WithFields(log.Fields{"snapshot": b.snapshotID, "size": b.size}).Info("created kopia snapshot successfully")
	return b.Details(ctx, nil)
}

// Restore writes the snapshot to a temporary tar archive and passes every
// entry to callback, which writes it through the server filesystem.
func (b *KopiaBackup) Restore(ctx context.Context, _ io.Reader, callback RestoreCallback) error {
	tmp, err := os.MkdirTemp(config.Get().System.TmpDirectory, "kopia-restore-*")
	if err != nil {
		return errors.Wrap(err, "backup: failed to create kopia restore directory")
	}
	defer os.RemoveAll(tmp)
	archive := filepath.Join(tmp, "snapshot.tar")
	if err := b.restoreToTar(ctx, archive); err != nil {
		return err
	}
	f, err := os.Open(archive)
	if err != nil {
		return errors.WithStack(err)
	}
	defer f.Close()
	return restoreTarStream(ctx, f, b.filter, callback)
}

// Export writes the snapshot to w as an uncompressed tar archive.
func (b *KopiaBackup) Export(ctx context.Context, w io.Writer) error {
	tmp, err := os.MkdirTemp(config.Get().System.TmpDirectory, "kopia-export-*")
	if err != nil {
		return errors.Wrap(err, "backup: failed to create kopia export directory")
	}
	defer os.RemoveAll(tmp)
	archive := filepath.Join(tmp, "snapshot.tar")
	if err := b.restoreToTar(ctx, archive); err != nil {
		return err
	}
	f, err := os.Open(archive)
	if err != nil {
		return errors.WithStack(err)
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return errors.WithStack(err)
}

func (b *KopiaBackup) restoreToTar(ctx context.Context, archive string) error {
	cfg, err := kopiaConfig()
	if err != nil {
		return err
	}
	if err := b.ensureConnected(ctx, cfg); err != nil {
		return err
	}
	if err := b.resolve(ctx); err != nil {
		return err
	}
	if _, stderr, err := b.run(ctx, cfg, nil, "snapshot", "restore", b.snapshotID, archive, "--mode=tar"); err != nil {
		if ctx.Err() != nil {
			return errors.WithStack(ctx.Err())
		}
		return errors.Wrap(err, "backup: kopia restore failed: "+stderr)
	}
	return nil
}

// Remove deletes every snapshot tagged with this backup, including incomplete
// ones left behind by an interrupted backup.
func (b *KopiaBackup) Remove() error {
	if err := b.validateIdentifier(); err != nil {
		return err
	}
	cfg, err := kopiaConfig()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if err := b.ensureConnected(ctx, cfg); err != nil {
		return err
	}
	snaps, err := b.snapshots(ctx, true, true)
	if err != nil {
		return err
	}
	if len(snaps) == 0 {
		return errors.WithStack(os.ErrNotExist)
	}
	return b.deleteSnapshots(ctx, cfg, snaps)
}

// ForgetKopiaServerSnapshots deletes every snapshot of a server.
func ForgetKopiaServerSnapshots(ctx context.Context, serverUUID string) error {
	cfg, err := kopiaConfig()
	if err != nil || !cfg.Enabled {
		return nil
	}
	b := NewKopia(nil, "", serverUUID, "")
	if err := b.ensureConnected(ctx, cfg); err != nil {
		return err
	}
	snaps, err := b.snapshots(ctx, false, true)
	if err != nil || len(snaps) == 0 {
		return err
	}
	return b.deleteSnapshots(ctx, cfg, snaps)
}

func (b *KopiaBackup) deleteSnapshots(ctx context.Context, cfg config.KopiaBackups, snaps []kopiaSnapshot) error {
	// Pins only keep snapshots from kopia's own retention; an explicit delete
	// removes pinned snapshots too.
	for _, s := range snaps {
		if _, stderr, err := b.run(ctx, cfg, nil, "snapshot", "delete", s.ID, "--delete"); err != nil {
			return errors.Wrap(err, "backup: kopia snapshot delete failed: "+stderr)
		}
	}
	b.log().WithField("snapshots", len(snaps)).Info("deleted kopia snapshots")
	return nil
}

func (b *KopiaBackup) resolve(ctx context.Context) error {
	if b.snapshotID != "" {
		return nil
	}
	if err := b.validateIdentifier(); err != nil {
		return err
	}
	snaps, err := b.snapshots(ctx, true, false)
	if err != nil {
		return err
	}
	if len(snaps) == 0 {
		return errors.WithStack(os.ErrNotExist)
	}
	b.snapshotID = snaps[len(snaps)-1].ID
	return nil
}

// snapshots lists the snapshots of this server, oldest first. When
// backupOnly is set, only snapshots of this backup are returned.
func (b *KopiaBackup) snapshots(ctx context.Context, backupOnly bool, incomplete bool) ([]kopiaSnapshot, error) {
	cfg, err := kopiaConfig()
	if err != nil {
		return nil, err
	}
	args := []string{"snapshot", "list", "--all", "--json", "--tags=" + snapshotServerTagPrefix + b.ServerId()}
	if backupOnly {
		args = append(args, "--tags="+snapshotBackupTagPrefix+b.Identifier())
	}
	if incomplete {
		args = append(args, "--incomplete")
	}
	out, stderr, err := b.run(ctx, cfg, nil, args...)
	if err != nil {
		return nil, errors.Wrap(err, "backup: failed to list kopia snapshots: "+stderr)
	}
	var snaps []kopiaSnapshot
	if trimmed := bytes.TrimSpace(out); len(trimmed) > 0 && string(trimmed) != "null" {
		if err := json.Unmarshal(trimmed, &snaps); err != nil {
			return nil, errors.Wrap(err, "backup: failed to parse kopia snapshot list")
		}
	}
	filtered := snaps[:0]
	for _, s := range snaps {
		if s.tag("server") != b.ServerId() {
			continue
		}
		if backupOnly && s.tag("backup") != b.Identifier() {
			continue
		}
		filtered = append(filtered, s)
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].StartTime.Before(filtered[j].StartTime) })
	return filtered, nil
}

// applyPolicy replaces the ignore rules of the server directory with the
// excluded entries, each anchored to the directory root, and sets the
// compression and retention options.
func (b *KopiaBackup) applyPolicy(ctx context.Context, cfg config.KopiaBackups, root string, excluded []string) error {
	args := []string{"policy", "set", root, "--clear-ignore"}
	if c := strings.TrimSpace(cfg.Compression); c != "" {
		args = append(args, "--compression="+c)
	}
	if r := cfg.Retention; r.Enabled() {
		args = append(args,
			fmt.Sprintf("--keep-latest=%d", r.KeepLast),
			fmt.Sprintf("--keep-hourly=%d", r.KeepHourly),
			fmt.Sprintf("--keep-daily=%d", r.KeepDaily),
			fmt.Sprintf("--keep-weekly=%d", r.KeepWeekly),
			fmt.Sprintf("--keep-monthly=%d", r.KeepMonthly),
			fmt.Sprintf("--keep-annual=%d", r.KeepYearly),
		)
	}
	if _, stderr, err := b.run(ctx, cfg, nil, args...); err != nil {
		return errors.Wrap(err, "backup: failed to set kopia policy: "+stderr)
	}
	for i := 0; i < len(excluded); i += kopiaRulesPerCall {
		end := min(i+kopiaRulesPerCall, len(excluded))
		args := []string{"policy", "set", root}
		for _, e := range excluded[i:end] {
			args = append(args, "--add-ignore="+kopiaIgnoreRule(e))
		}
		if _, stderr, err := b.run(ctx, cfg, nil, args...); err != nil {
			return errors.Wrap(err, "backup: failed to set kopia ignore rules: "+stderr)
		}
	}
	return nil
}

// ensureConnected connects to the configured repository when the kopia
// configuration file does not exist yet, creating the repository when
// connecting fails and auto_create is enabled.
func (b *KopiaBackup) ensureConnected(ctx context.Context, cfg config.KopiaBackups) error {
	if _, err := os.Stat(cfg.ConfigFile); err == nil {
		return nil
	}
	if strings.TrimSpace(cfg.RepositoryType) == "" {
		return errors.New("backup: kopia is not connected (" + cfg.ConfigFile + " does not exist) and no repository_type is configured")
	}
	if err := os.MkdirAll(filepath.Dir(cfg.ConfigFile), 0o700); err != nil {
		return errors.Wrap(err, "backup: failed to create kopia configuration directory")
	}
	for _, f := range cfg.RepositoryFlags {
		if !strings.HasPrefix(f, "--") {
			return errors.New("backup: kopia repository_flags must start with --")
		}
	}
	connect := append([]string{"repository", "connect", cfg.RepositoryType}, cfg.RepositoryFlags...)
	_, cerr, err := b.run(ctx, cfg, nil, connect...)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return errors.WithStack(ctx.Err())
	}
	if !cfg.AutoCreate {
		return errors.Wrap(err, "backup: failed to connect to kopia repository: "+cerr)
	}
	create := append([]string{"repository", "create", cfg.RepositoryType}, cfg.RepositoryFlags...)
	if _, stderr, err := b.run(ctx, cfg, nil, create...); err != nil {
		return errors.Wrap(err, "backup: failed to create kopia repository: "+stderr)
	}
	b.log().Info("created kopia repository")
	return nil
}

func (b *KopiaBackup) run(ctx context.Context, cfg config.KopiaBackups, stdout io.Writer, args ...string) ([]byte, string, error) {
	full := append([]string{
		"--config-file=" + cfg.ConfigFile,
		"--log-dir=" + filepath.Join(filepath.Dir(cfg.ConfigFile), "logs"),
		"--no-progress",
	}, args...)
	return cliCommand{
		binary: cfg.Binary,
		args:   full,
		env:    kopiaEnv(cfg),
		stdout: stdout,
	}.run(ctx)
}

func kopiaEnv(cfg config.KopiaBackups) []string {
	password := cfg.Password
	if password == "" && cfg.PasswordEnv != "" {
		password = os.Getenv(cfg.PasswordEnv)
	}
	return buildToolEnv(kopiaEnvKeys, cfg.Env,
		[2]string{"KOPIA_PASSWORD", password},
		[2]string{"KOPIA_CHECK_FOR_UPDATES", "false"},
	)
}

func kopiaConfig() (config.KopiaBackups, error) {
	cfg := config.Get().System.Backups.Kopia
	if strings.TrimSpace(cfg.Binary) == "" {
		cfg.Binary = "kopia"
	}
	if strings.TrimSpace(cfg.ConfigFile) == "" {
		cfg.ConfigFile = filepath.Join(config.Get().System.RootDirectory, "kopia", "repository.config")
	}
	if cfg.Password == "" && (cfg.PasswordEnv == "" || os.Getenv(cfg.PasswordEnv) == "") {
		return cfg, errors.New("backup: kopia repository password is not configured")
	}
	return cfg, nil
}

// kopiaIgnoreRule anchors an excluded path to the snapshot root.
func kopiaIgnoreRule(rel string) string {
	dir := strings.HasSuffix(rel, "/")
	name := escapeGlob(strings.TrimSuffix(rel, "/"))
	// Trailing spaces are dropped from gitignore style rules unless escaped.
	trimmed := strings.TrimRight(name, " ")
	name = trimmed + strings.Repeat("\\ ", len(name)-len(trimmed))
	rule := "/" + name
	if dir {
		rule += "/"
	}
	return rule
}

func parseKopiaSnapshot(out []byte) (*kopiaSnapshot, error) {
	out = bytes.TrimSpace(out)
	// Some versions print a list even for a single source.
	if len(out) > 0 && out[0] == '[' {
		var list []kopiaSnapshot
		if err := json.Unmarshal(out, &list); err != nil || len(list) == 0 {
			return nil, errors.New("backup: kopia did not report the created snapshot")
		}
		return &list[len(list)-1], nil
	}
	var snap kopiaSnapshot
	if err := json.Unmarshal(out, &snap); err != nil || snap.ID == "" {
		return nil, errors.New("backup: kopia did not report the created snapshot")
	}
	return &snap, nil
}
