package backup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // stable companion value, see Checksum
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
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
	// ResticAdapter stores deduplicated snapshots in a restic repository.
	ResticAdapter AdapterType = "restic"
	// ResticChecksumType is reported to the panel; the checksum is the snapshot ID.
	ResticChecksumType = "restic"

	snapshotServerTagPrefix = "server:"
	snapshotBackupTagPrefix = "backup:"
)

// resticEnvKeys are removed from the daemon environment before the configured
// values are added, so nothing inherited points restic at another repository.
var resticEnvKeys = []string{"RESTIC_REPOSITORY", "RESTIC_REPOSITORY_FILE", "RESTIC_PASSWORD", "RESTIC_PASSWORD_FILE", "RESTIC_PASSWORD_COMMAND"}

// ResticBackup creates and restores server backups with restic. Every
// snapshot is tagged with the server UUID and the panel backup UUID, so it can
// be found again without any local state.
type ResticBackup struct {
	Backup
	snapshotID string
	size       int64
	filter     RestoreFilter
}

var (
	_ BackupInterface = (*ResticBackup)(nil)
	_ RestoreFilterer = (*ResticBackup)(nil)
	_ Exporter        = (*ResticBackup)(nil)
)

// NewRestic returns a restic backup adapter for the backup uuid of server suuid.
func NewRestic(client remote.Client, uuid string, suuid string, ignore string) *ResticBackup {
	return &ResticBackup{Backup: Backup{
		client:     client,
		Uuid:       uuid,
		ServerUuid: suuid,
		Ignore:     ignore,
		adapter:    ResticAdapter,
	}}
}

// LocateRestic finds the snapshot of an existing backup. It returns an error
// wrapping os.ErrNotExist when the repository holds no such snapshot.
func LocateRestic(ctx context.Context, client remote.Client, uuid string, suuid string) (*ResticBackup, error) {
	b := NewRestic(client, uuid, suuid, "")
	if err := b.validateIdentifier(); err != nil {
		return nil, err
	}
	snaps, err := b.snapshots(ctx, true)
	if err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		return nil, errors.WithStack(os.ErrNotExist)
	}
	newest := snaps[len(snaps)-1]
	b.snapshotID = newest.ID
	if newest.Summary != nil {
		b.size = newest.Summary.TotalBytesProcessed
	}
	return b, nil
}

// ResticAvailable reports whether the restic adapter is enabled, configured
// and its binary can be found.
func ResticAvailable() bool {
	cfg, err := resticConfig()
	if err != nil || !cfg.Enabled {
		return false
	}
	_, err = exec.LookPath(cfg.Binary)
	return err == nil
}

// WithLogContext attaches additional context to the log output for this backup.
func (b *ResticBackup) WithLogContext(c map[string]interface{}) { b.logContext = c }

// SetRestoreFilter sets the filter applied to entries while restoring.
func (b *ResticBackup) SetRestoreFilter(f RestoreFilter) { b.filter = f }

// Path returns an empty string, restic backups are not stored as local files.
func (b *ResticBackup) Path() string { return "" }

// SnapshotID returns the restic snapshot ID once it is known.
func (b *ResticBackup) SnapshotID() string { return b.snapshotID }

// Size returns the number of bytes stored in the snapshot.
func (b *ResticBackup) Size() (int64, error) {
	if b.snapshotID == "" {
		return 0, errors.New("backup: restic snapshot not resolved")
	}
	return b.size, nil
}

// Checksum returns the SHA1 of the snapshot ID. Details reports the snapshot
// ID itself with checksum type "restic".
func (b *ResticBackup) Checksum() ([]byte, error) {
	if b.snapshotID == "" {
		return nil, errors.New("backup: restic snapshot not resolved")
	}
	sum := sha1.Sum([]byte(b.snapshotID)) //nolint:gosec // identifier companion, not integrity
	return sum[:], nil
}

// Details returns the snapshot ID and size for the panel.
func (b *ResticBackup) Details(_ context.Context, parts []remote.BackupPart) (*ArchiveDetails, error) {
	if b.snapshotID == "" {
		return nil, errors.New("backup: restic snapshot not resolved")
	}
	return &ArchiveDetails{
		Checksum:     b.snapshotID,
		ChecksumType: ResticChecksumType,
		Size:         b.size,
		Parts:        parts,
	}, nil
}

type resticSummary struct {
	MessageType         string `json:"message_type"`
	SnapshotID          string `json:"snapshot_id"`
	TotalBytesProcessed int64  `json:"total_bytes_processed"`
	TotalFilesProcessed int64  `json:"total_files_processed"`
	DataAdded           int64  `json:"data_added"`
	Message             string `json:"message"`
	Error               *struct {
		Message string `json:"message"`
	} `json:"error"`
	Item string `json:"item"`
}

type resticSnapshot struct {
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	Tags    []string  `json:"tags"`
	Paths   []string  `json:"paths"`
	Summary *struct {
		TotalBytesProcessed int64 `json:"total_bytes_processed"`
	} `json:"summary"`
}

// Generate creates a snapshot of the server directory. Entries matching the
// ignore list or the egg denylist are excluded, the backup tool is interrupted
// when ctx is canceled, and the snapshot ID and size are reported.
func (b *ResticBackup) Generate(ctx context.Context, fsys *filesystem.Filesystem, ignore string) (*ArchiveDetails, error) {
	if err := b.validateIdentifier(); err != nil {
		return nil, err
	}
	cfg, err := resticConfig()
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return nil, errors.New("backup: restic adapter is not enabled in the Wings config (system.backups.restic.enabled)")
	}
	if _, err := exec.LookPath(cfg.Binary); err != nil {
		return nil, errors.Wrap(err, "backup: restic binary not found")
	}
	root := fsys.Path()
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return nil, errors.New("backup: server data directory is not accessible for restic backup")
	}
	if err := b.ensureRepository(ctx, cfg); err != nil {
		return nil, err
	}

	sel, err := fsys.SelectBackupEntries(ctx, ignore)
	if err != nil {
		return nil, errors.WrapIf(err, "backup: failed to select files for restic backup")
	}

	args := []string{"backup", ".", "--json", "--host", cfg.Host,
		"--tag", snapshotServerTagPrefix + b.ServerId(),
		"--tag", snapshotBackupTagPrefix + b.Identifier(),
	}
	if len(sel.Excluded) > 0 {
		f, err := os.CreateTemp(config.Get().System.TmpDirectory, "restic-exclude-*")
		if err != nil {
			return nil, errors.Wrap(err, "backup: failed to create restic exclude file")
		}
		defer os.Remove(f.Name())
		w := bufio.NewWriter(f)
		for _, e := range sel.Excluded {
			_, _ = w.WriteString(resticExcludePattern(root, e) + "\n")
		}
		if err := w.Flush(); err != nil {
			_ = f.Close()
			return nil, errors.Wrap(err, "backup: failed to write restic exclude file")
		}
		if err := f.Close(); err != nil {
			return nil, errors.Wrap(err, "backup: failed to write restic exclude file")
		}
		args = append(args, "--exclude-file", f.Name())
	}
	if c := strings.TrimSpace(cfg.Compression); c != "" {
		args = append(args, "--compression", c)
	}
	if cfg.ReadConcurrency > 0 {
		args = append(args, "--read-concurrency", fmt.Sprint(cfg.ReadConcurrency))
	}
	if cfg.PackSize > 0 {
		args = append(args, "--pack-size", fmt.Sprint(cfg.PackSize))
	}
	// Point restic at the newest snapshot of this server so unchanged files
	// are not read again.
	if parent := b.latestServerSnapshot(ctx, cfg); parent != "" {
		args = append(args, "--parent", parent)
	}

	b.log().WithFields(log.Fields{"root": root, "excluded": len(sel.Excluded)}).Info("creating restic snapshot for server")
	out, stderr, err := b.run(ctx, cfg, root, nil, args...)
	summary, msgs := parseResticBackupOutput(out)
	if err != nil {
		// Exit code 3 means the snapshot was written but some files could not be read.
		if exitCode(err) == 3 && summary != nil && summary.SnapshotID != "" {
			b.log().WithField("errors", strings.Join(msgs, "; ")).Warn("restic snapshot created with unreadable files")
		} else {
			if ctx.Err() != nil {
				return nil, errors.WithStack(ctx.Err())
			}
			return nil, errors.Wrap(err, "backup: restic backup failed: "+firstNonEmpty(stderr, strings.Join(msgs, "; ")))
		}
	}
	if summary == nil || summary.SnapshotID == "" {
		return nil, errors.New("backup: restic did not report the created snapshot")
	}
	b.snapshotID = summary.SnapshotID
	b.size = summary.TotalBytesProcessed

	if cfg.Retention.Enabled() {
		if err := b.applyRetention(ctx, cfg); err != nil {
			b.log().WithField("error", err).Warn("failed to apply restic retention policy")
		}
	}

	b.log().WithFields(log.Fields{"snapshot": b.snapshotID, "size": b.size}).Info("created restic snapshot successfully")
	return b.Details(ctx, nil)
}

// Restore streams the snapshot as a tar archive and passes every entry to
// callback, which writes it through the server filesystem.
func (b *ResticBackup) Restore(ctx context.Context, _ io.Reader, callback RestoreCallback) error {
	pr, pw := io.Pipe()
	errc := make(chan error, 1)
	go func() {
		err := b.Export(ctx, pw)
		_ = pw.CloseWithError(err)
		errc <- err
	}()
	rerr := restoreTarStream(ctx, pr, b.filter, callback)
	// Stop the export if the restore ended early.
	_ = pr.CloseWithError(errors.New("backup: restore finished"))
	eerr := <-errc
	if rerr != nil {
		return rerr
	}
	if eerr != nil {
		return eerr
	}
	return nil
}

// Export writes the snapshot to w as an uncompressed tar archive.
func (b *ResticBackup) Export(ctx context.Context, w io.Writer) error {
	cfg, err := resticConfig()
	if err != nil {
		return err
	}
	if err := b.resolve(ctx); err != nil {
		return err
	}
	_, stderr, err := b.run(ctx, cfg, "", w, "dump", "--archive", "tar", b.snapshotID, "/")
	if err != nil {
		if ctx.Err() != nil {
			return errors.WithStack(ctx.Err())
		}
		return errors.Wrap(err, "backup: restic dump failed: "+stderr)
	}
	return nil
}

// Remove forgets every snapshot tagged with this backup.
func (b *ResticBackup) Remove() error {
	if err := b.validateIdentifier(); err != nil {
		return err
	}
	cfg, err := resticConfig()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	snaps, err := b.snapshots(ctx, true)
	if err != nil {
		return err
	}
	if len(snaps) == 0 {
		return errors.WithStack(os.ErrNotExist)
	}
	args := []string{"forget"}
	for _, s := range snaps {
		args = append(args, s.ID)
	}
	if cfg.Prune {
		args = append(args, "--prune")
	}
	if _, stderr, err := b.run(ctx, cfg, "", nil, args...); err != nil {
		return errors.Wrap(err, "backup: restic forget failed: "+stderr)
	}
	b.log().WithField("snapshots", len(snaps)).Info("forgot restic snapshots")
	return nil
}

// ForgetResticServerSnapshots forgets every snapshot of a server.
func ForgetResticServerSnapshots(ctx context.Context, serverUUID string) error {
	cfg, err := resticConfig()
	if err != nil || !cfg.Enabled {
		return nil
	}
	b := NewRestic(nil, "", serverUUID, "")
	snaps, err := b.snapshots(ctx, false)
	if err != nil || len(snaps) == 0 {
		return err
	}
	args := []string{"forget"}
	for _, s := range snaps {
		args = append(args, s.ID)
	}
	if cfg.Prune {
		args = append(args, "--prune")
	}
	if _, stderr, err := b.run(ctx, cfg, "", nil, args...); err != nil {
		return errors.Wrap(err, "backup: restic forget failed: "+stderr)
	}
	return nil
}

func (b *ResticBackup) resolve(ctx context.Context) error {
	if b.snapshotID != "" {
		return nil
	}
	if err := b.validateIdentifier(); err != nil {
		return err
	}
	snaps, err := b.snapshots(ctx, true)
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
func (b *ResticBackup) snapshots(ctx context.Context, backupOnly bool) ([]resticSnapshot, error) {
	cfg, err := resticConfig()
	if err != nil {
		return nil, err
	}
	tag := snapshotServerTagPrefix + b.ServerId()
	if backupOnly {
		tag += "," + snapshotBackupTagPrefix + b.Identifier()
	}
	out, stderr, err := b.run(ctx, cfg, "", nil, "snapshots", "--json", "--tag", tag)
	if err != nil {
		return nil, errors.Wrap(err, "backup: failed to list restic snapshots: "+stderr)
	}
	var snaps []resticSnapshot
	if trimmed := bytes.TrimSpace(out); len(trimmed) > 0 && string(trimmed) != "null" {
		if err := json.Unmarshal(trimmed, &snaps); err != nil {
			return nil, errors.Wrap(err, "backup: failed to parse restic snapshot list")
		}
	}
	// Only trust snapshots that carry the exact tags.
	filtered := snaps[:0]
	for _, s := range snaps {
		if !hasTag(s.Tags, snapshotServerTagPrefix+b.ServerId()) {
			continue
		}
		if backupOnly && !hasTag(s.Tags, snapshotBackupTagPrefix+b.Identifier()) {
			continue
		}
		filtered = append(filtered, s)
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].Time.Before(filtered[j].Time) })
	return filtered, nil
}

func (b *ResticBackup) latestServerSnapshot(ctx context.Context, cfg config.ResticBackups) string {
	snaps, err := b.snapshots(ctx, false)
	if err != nil || len(snaps) == 0 {
		return ""
	}
	return snaps[len(snaps)-1].ID
}

func (b *ResticBackup) applyRetention(ctx context.Context, cfg config.ResticBackups) error {
	r := cfg.Retention
	args := []string{"forget", "--tag", snapshotServerTagPrefix + b.ServerId(), "--host", cfg.Host, "--group-by", "host"}
	add := func(flag string, v int) {
		if v > 0 {
			args = append(args, flag, fmt.Sprint(v))
		}
	}
	add("--keep-last", r.KeepLast)
	add("--keep-hourly", r.KeepHourly)
	add("--keep-daily", r.KeepDaily)
	add("--keep-weekly", r.KeepWeekly)
	add("--keep-monthly", r.KeepMonthly)
	add("--keep-yearly", r.KeepYearly)
	if cfg.Prune {
		args = append(args, "--prune")
	}
	if _, stderr, err := b.run(ctx, cfg, "", nil, args...); err != nil {
		return errors.Wrap(err, "backup: restic forget failed: "+stderr)
	}
	return nil
}

// ensureRepository initializes the repository when it does not exist yet and
// auto_init is enabled.
func (b *ResticBackup) ensureRepository(ctx context.Context, cfg config.ResticBackups) error {
	if _, _, err := b.run(ctx, cfg, "", nil, "cat", "config"); err == nil {
		return nil
	} else if ctx.Err() != nil {
		return errors.WithStack(ctx.Err())
	} else if !cfg.AutoInit {
		return errors.Wrap(err, "backup: restic repository is not accessible")
	}
	if _, stderr, err := b.run(ctx, cfg, "", nil, "init"); err != nil {
		return errors.Wrap(err, "backup: failed to initialize restic repository: "+stderr)
	}
	b.log().Info("initialized restic repository")
	return nil
}

func (b *ResticBackup) run(ctx context.Context, cfg config.ResticBackups, dir string, stdout io.Writer, args ...string) ([]byte, string, error) {
	return cliCommand{
		binary: cfg.Binary,
		args:   args,
		env:    resticEnv(cfg),
		dir:    dir,
		stdout: stdout,
	}.run(ctx)
}

func resticEnv(cfg config.ResticBackups) []string {
	password := cfg.Password
	if password == "" && cfg.PasswordEnv != "" {
		password = os.Getenv(cfg.PasswordEnv)
	}
	return buildToolEnv(resticEnvKeys, cfg.Env,
		[2]string{"RESTIC_REPOSITORY", strings.TrimSpace(cfg.Repository)},
		[2]string{"RESTIC_PASSWORD", password},
		[2]string{"RESTIC_PASSWORD_FILE", strings.TrimSpace(cfg.PasswordFile)},
		[2]string{"RESTIC_PROGRESS_FPS", "0.2"},
	)
}

func resticConfig() (config.ResticBackups, error) {
	cfg := config.Get().System.Backups.Restic
	if strings.TrimSpace(cfg.Binary) == "" {
		cfg.Binary = "restic"
	}
	if strings.TrimSpace(cfg.Host) == "" {
		cfg.Host = "featherwings"
	}
	if strings.TrimSpace(cfg.Repository) == "" {
		return cfg, errors.New("backup: restic repository is not configured")
	}
	if cfg.Password == "" && cfg.PasswordFile == "" && (cfg.PasswordEnv == "" || os.Getenv(cfg.PasswordEnv) == "") {
		return cfg, errors.New("backup: restic repository password is not configured")
	}
	return cfg, nil
}

// resticExcludePattern anchors an excluded path to the server root so that it
// only matches that exact entry.
// restic expands environment variables in exclude files, so "$" is doubled.
func resticExcludePattern(root, rel string) string {
	return strings.ReplaceAll(escapeGlob(path.Join(root, strings.TrimSuffix(rel, "/"))), "$", "$$")
}

func parseResticBackupOutput(out []byte) (*resticSummary, []string) {
	var summary *resticSummary
	var msgs []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var m resticSummary
		if err := json.Unmarshal(line, &m); err != nil {
			continue
		}
		switch m.MessageType {
		case "summary":
			mm := m
			summary = &mm
		case "error":
			if m.Error != nil {
				msgs = append(msgs, strings.TrimSpace(m.Item+": "+m.Error.Message))
			}
		case "exit_error":
			msgs = append(msgs, m.Message)
		}
	}
	return summary, msgs
}

func hasTag(tags []string, tag string) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
