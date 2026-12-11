package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"emperror.dev/errors"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/server/filesystem"
	"github.com/mythicalltd/featherwings/system"
)

const (
	snapTestServer = "11111111-2222-4333-8444-555555555555"
	snapTestBackup = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	snapTestOther  = "99999999-8888-4777-8666-555555555555"
	snapTestSecret = "s3cr3t-repo-pass"
)

// fakeRestic is a stand-in for the restic binary. It records its arguments and
// RESTIC_* environment and answers from files in $FAKE_DIR.
const fakeRestic = `#!/bin/sh
echo "$@" >> "$FAKE_DIR/args.log"
env | grep '^RESTIC_' | sort >> "$FAKE_DIR/env.log"
case "$1" in
cat)
  [ -f "$FAKE_DIR/initialized" ] || { echo "Fatal: repository does not exist" >&2; exit 10; }
  exit 0 ;;
init)
  touch "$FAKE_DIR/initialized"; exit 0 ;;
snapshots)
  if [ -f "$FAKE_DIR/snapshots.json" ]; then cat "$FAKE_DIR/snapshots.json"; else echo "[]"; fi
  exit 0 ;;
backup)
  pwd > "$FAKE_DIR/cwd"
  while [ $# -gt 0 ]; do
    if [ "$1" = "--exclude-file" ]; then cp "$2" "$FAKE_DIR/exclude.txt"; fi
    shift
  done
  if [ -f "$FAKE_DIR/slow" ]; then
    sleep 30 &
    child=$!
    trap 'kill $child 2>/dev/null; echo interrupted > "$FAKE_DIR/interrupted"; exit 130' INT
    wait $child
  fi
  echo '{"message_type":"status","percent_done":0.5}'
  echo '{"message_type":"summary","files_new":3,"total_files_processed":3,"total_bytes_processed":4096,"snapshot_id":"abc123def456"}'
  exit 0 ;;
dump)
  cat "$FAKE_DIR/dump.tar"; exit 0 ;;
forget)
  shift; echo "$@" > "$FAKE_DIR/forgot"; exit 0 ;;
esac
echo "unknown command $1" >&2
exit 2
`

// fakeKopia is a stand-in for the kopia binary.
const fakeKopia = `#!/bin/sh
echo "$@" >> "$FAKE_DIR/args.log"
env | grep '^KOPIA_' | sort >> "$FAKE_DIR/env.log"
while [ $# -gt 0 ]; do
  case "$1" in
  --*) shift ;;
  *) break ;;
  esac
done
case "$1 $2" in
"repository connect")
  [ -f "$FAKE_DIR/created" ] || { echo "repository not found" >&2; exit 1; }
  exit 0 ;;
"repository create")
  touch "$FAKE_DIR/created"; exit 0 ;;
"policy set")
  shift 2; echo "$@" >> "$FAKE_DIR/policy.log"; exit 0 ;;
"snapshot create")
  if [ -f "$FAKE_DIR/slow" ]; then
    sleep 30 &
    child=$!
    trap 'kill $child 2>/dev/null; echo interrupted > "$FAKE_DIR/interrupted"; exit 130' INT
    wait $child
  fi
  echo '{"id":"k0ffee","startTime":"2026-12-11T10:00:00Z","tags":{"tag:server":"x"},"stats":{"totalSize":8192},"rootEntry":{"summ":{"size":8192}}}'
  exit 0 ;;
"snapshot list")
  if [ -f "$FAKE_DIR/snapshots.json" ]; then cat "$FAKE_DIR/snapshots.json"; else echo "[]"; fi
  exit 0 ;;
"snapshot restore")
  cp "$FAKE_DIR/dump.tar" "$4"; exit 0 ;;
"snapshot pin")
  echo "$3 $4" >> "$FAKE_DIR/pins.log"; exit 0 ;;
"snapshot delete")
  echo "$3" >> "$FAKE_DIR/deleted.log"; exit 0 ;;
esac
echo "unknown command $1 $2" >&2
exit 2
`

type snapshotTestEnv struct {
	fake string
	root string
	fsys *filesystem.Filesystem
}

func writeFakeBinary(t *testing.T, script string) (bin string, fake string) {
	t.Helper()
	dir := t.TempDir()
	fake = filepath.Join(dir, "state")
	require.NoError(t, os.MkdirAll(fake, 0o755))
	bin = filepath.Join(dir, "tool")
	require.NoError(t, os.WriteFile(bin, []byte(script), 0o755))
	return bin, fake
}

// resolvedRoot returns the server directory with symlinks resolved, which is
// the path the filesystem reports (for example /private/var instead of /var on macOS).
func (e *snapshotTestEnv) resolvedRoot() string {
	if resolved, err := filepath.EvalSymlinks(e.root); err == nil {
		return resolved
	}
	return e.root
}

// newSnapshotTestEnv configures Wings with the fake binary for both adapters
// and creates a server directory with a denylisted file.
func newSnapshotTestEnv(t *testing.T, script string) *snapshotTestEnv {
	t.Helper()
	bin, fake := writeFakeBinary(t, script)
	base := t.TempDir()
	config.Set(&config.Configuration{
		AuthenticationToken: "test-token",
		System: config.SystemConfiguration{
			RootDirectory:   filepath.Join(base, "root"),
			TmpDirectory:    t.TempDir(),
			BackupDirectory: filepath.Join(base, "backups"),
			Backups: config.Backups{
				Restic: config.ResticBackups{
					Enabled:     true,
					Binary:      bin,
					Repository:  "/srv/restic-repo",
					Password:    snapTestSecret,
					Host:        "featherwings",
					AutoInit:    true,
					Compression: "auto",
					Env:         map[string]string{"FAKE_DIR": fake},
				},
				Kopia: config.KopiaBackups{
					Enabled:         true,
					Binary:          bin,
					RepositoryType:  "filesystem",
					RepositoryFlags: []string{"--path=/srv/kopia-repo"},
					Password:        snapTestSecret,
					AutoCreate:      true,
					Env:             map[string]string{"FAKE_DIR": fake},
				},
			},
		},
	})
	root := filepath.Join(base, "server")
	for name, content := range map[string]string{
		"keep.txt":           "keep",
		"logs/a.log":         "a",
		"logs/keep.log":      "k",
		"plugins/secret.yml": "token: abc",
		"plugins/ok.yml":     "ok",
		"cache/one.bin":      "1",
		"cache/two.bin":      "2",
	} {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	fsys, err := filesystem.New(root, 0, []string{"/plugins/secret.yml"})
	require.NoError(t, err)
	return &snapshotTestEnv{fake: fake, root: root, fsys: fsys}
}

func (e *snapshotTestEnv) read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.fake, name))
	require.NoError(t, err, name)
	return string(b)
}

const snapTestIgnore = "logs/*\n!logs/keep.log\ncache/\n"

func TestResticGenerateTagsExcludesAndReportsSnapshot(t *testing.T) {
	e := newSnapshotTestEnv(t, fakeRestic)
	b := NewRestic(nil, snapTestBackup, snapTestServer, snapTestIgnore)

	ad, err := b.Generate(context.Background(), e.fsys, snapTestIgnore)
	require.NoError(t, err)
	require.Equal(t, "abc123def456", ad.Checksum)
	require.Equal(t, ResticChecksumType, ad.ChecksumType)
	require.EqualValues(t, 4096, ad.Size)
	size, err := b.Size()
	require.NoError(t, err)
	require.EqualValues(t, 4096, size)
	sum, err := b.Checksum()
	require.NoError(t, err)
	require.Len(t, sum, 20)

	args := e.read(t, "args.log")
	require.Contains(t, args, "init", "the repository is initialized when it does not exist")
	require.Contains(t, args, "backup . --json --host featherwings --tag server:"+snapTestServer+" --tag backup:"+snapTestBackup)
	require.Contains(t, args, "--compression auto")
	require.NotContains(t, args, snapTestSecret, "the password must never be passed as an argument")

	env := e.read(t, "env.log")
	require.Contains(t, env, "RESTIC_PASSWORD="+snapTestSecret)
	require.Contains(t, env, "RESTIC_REPOSITORY=/srv/restic-repo")

	cwd := strings.TrimSpace(e.read(t, "cwd"))
	require.Equal(t, e.resolvedRoot(), cwd, "restic runs inside the server root")

	lines := strings.Split(strings.TrimSpace(e.read(t, "exclude.txt")), "\n")
	sort.Strings(lines)
	require.Equal(t, []string{
		escapeGlob(e.resolvedRoot()) + "/cache",
		escapeGlob(e.resolvedRoot()) + "/logs/a.log",
		escapeGlob(e.resolvedRoot()) + "/plugins/secret.yml",
	}, lines)
}

func TestResticGenerateIsInterruptedOnCancel(t *testing.T) {
	e := newSnapshotTestEnv(t, fakeRestic)
	require.NoError(t, os.WriteFile(filepath.Join(e.fake, "initialized"), nil, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(e.fake, "slow"), nil, 0o644))
	b := NewRestic(nil, snapTestBackup, snapTestServer, "")

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for i := 0; i < 200; i++ {
			if _, err := os.Stat(filepath.Join(e.fake, "cwd")); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := b.Generate(ctx, e.fsys, "")
	require.Error(t, err)
	require.ErrorIs(t, err, context.Canceled)
	require.Less(t, time.Since(start), 10*time.Second)
	require.Equal(t, "interrupted", strings.TrimSpace(e.read(t, "interrupted")), "restic gets SIGINT so it can release its lock")
	require.Empty(t, b.SnapshotID())
}

func TestResticGenerateRefusesInvalidIdentifierAndDisabledAdapter(t *testing.T) {
	e := newSnapshotTestEnv(t, fakeRestic)
	_, err := NewRestic(nil, "../escape", snapTestServer, "").Generate(context.Background(), e.fsys, "")
	require.Error(t, err)

	cfg := config.Get()
	cfg.System.Backups.Restic.Enabled = false
	config.Set(cfg)
	require.False(t, ResticAvailable())
	_, err = NewRestic(nil, snapTestBackup, snapTestServer, "").Generate(context.Background(), e.fsys, "")
	require.ErrorContains(t, err, "not enabled")
	_, err = os.Stat(filepath.Join(e.fake, "args.log"))
	require.True(t, os.IsNotExist(err), "nothing is run when the adapter is disabled")
}

type tarEntry struct {
	name     string
	typ      byte
	body     string
	linkname string
}

func buildTar(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, en := range entries {
		hdr := &tar.Header{Name: en.name, Typeflag: en.typ, Mode: 0o644, ModTime: time.Unix(1700000000, 0), Linkname: en.linkname}
		if en.typ == tar.TypeDir {
			hdr.Mode = 0o755
		}
		if en.typ == tar.TypeReg {
			hdr.Size = int64(len(en.body))
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if en.typ == tar.TypeReg {
			_, err := tw.Write([]byte(en.body))
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

func snapshotList(t *testing.T, dir string, json string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "snapshots.json"), []byte(json), 0o644))
}

const resticSnapshotsJSON = `[
 {"id":"older111","time":"2026-12-10T10:00:00Z","tags":["server:` + snapTestServer + `","backup:` + snapTestBackup + `"],"summary":{"total_bytes_processed":100}},
 {"id":"newer222","time":"2026-12-11T10:00:00Z","tags":["server:` + snapTestServer + `","backup:` + snapTestBackup + `"],"summary":{"total_bytes_processed":200}},
 {"id":"spoofed3","time":"2026-12-11T11:00:00Z","tags":["server:` + snapTestServer + `","backup:` + snapTestOther + `"]}
]`

type restored struct {
	mu      sync.Mutex
	entries map[string]string
}

func (r *restored) callback(file string, info fs.FileInfo, rc io.ReadCloser) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.entries == nil {
		r.entries = map[string]string{}
	}
	switch {
	case info.IsDir():
		r.entries[file] = "dir"
	case info.Mode()&fs.ModeSymlink != 0:
		h, _ := info.Sys().(*tar.Header)
		r.entries[file] = "link:" + h.Linkname
	default:
		b, err := io.ReadAll(rc)
		if err != nil {
			return err
		}
		r.entries[file] = string(b)
	}
	return nil
}

func TestResticRestoreLocatesSnapshotAndFiltersEntries(t *testing.T) {
	e := newSnapshotTestEnv(t, fakeRestic)
	snapshotList(t, e.fake, resticSnapshotsJSON)
	require.NoError(t, os.WriteFile(filepath.Join(e.fake, "dump.tar"), buildTar(t, []tarEntry{
		{name: "sub/", typ: tar.TypeDir},
		{name: "sub/a.txt", typ: tar.TypeReg, body: "hello"},
		{name: "link", typ: tar.TypeSymlink, linkname: "sub/a.txt"},
		{name: "plugins/secret.yml", typ: tar.TypeReg, body: "overwritten"},
		{name: "/abs.txt", typ: tar.TypeReg, body: "abs"},
	}), 0o644))

	b, err := LocateRestic(context.Background(), nil, snapTestBackup, snapTestServer)
	require.NoError(t, err)
	require.Equal(t, "newer222", b.SnapshotID(), "the newest snapshot of the backup is used, never another backup's")
	size, _ := b.Size()
	require.EqualValues(t, 200, size)

	b.SetRestoreFilter(func(p string, dir bool) bool { return p != "plugins/secret.yml" })
	var r restored
	require.NoError(t, b.Restore(context.Background(), nil, r.callback))
	require.Equal(t, map[string]string{
		"sub":       "dir",
		"sub/a.txt": "hello",
		"link":      "link:sub/a.txt",
		"abs.txt":   "abs",
	}, r.entries)
	require.Contains(t, e.read(t, "args.log"), "dump --archive tar newer222 /")
}

func TestResticRestoreRejectsTraversal(t *testing.T) {
	e := newSnapshotTestEnv(t, fakeRestic)
	snapshotList(t, e.fake, resticSnapshotsJSON)
	require.NoError(t, os.WriteFile(filepath.Join(e.fake, "dump.tar"), buildTar(t, []tarEntry{
		{name: "ok.txt", typ: tar.TypeReg, body: "ok"},
		{name: "sub/../../evil.txt", typ: tar.TypeReg, body: "evil"},
		{name: "after.txt", typ: tar.TypeReg, body: "after"},
	}), 0o644))
	b, err := LocateRestic(context.Background(), nil, snapTestBackup, snapTestServer)
	require.NoError(t, err)
	var r restored
	err = b.Restore(context.Background(), nil, r.callback)
	require.ErrorIs(t, err, ErrUnsafeArchiveEntry)
	require.Equal(t, map[string]string{"ok.txt": "ok"}, r.entries)
}

func TestResticRemoveForgetsOnlyThisBackup(t *testing.T) {
	e := newSnapshotTestEnv(t, fakeRestic)
	require.ErrorIs(t, NewRestic(nil, snapTestBackup, snapTestServer, "").Remove(), os.ErrNotExist)
	_, err := LocateRestic(context.Background(), nil, snapTestBackup, snapTestServer)
	require.ErrorIs(t, err, os.ErrNotExist)

	snapshotList(t, e.fake, resticSnapshotsJSON)
	require.NoError(t, NewRestic(nil, snapTestBackup, snapTestServer, "").Remove())
	require.Equal(t, "older111 newer222", strings.TrimSpace(e.read(t, "forgot")))
	require.Contains(t, e.read(t, "args.log"), "snapshots --json --tag server:"+snapTestServer+",backup:"+snapTestBackup)
}

func TestKopiaGenerateConnectsSetsPolicyAndReportsSnapshot(t *testing.T) {
	e := newSnapshotTestEnv(t, fakeKopia)
	b := NewKopia(nil, snapTestBackup, snapTestServer, snapTestIgnore)
	ad, err := b.Generate(context.Background(), e.fsys, snapTestIgnore)
	require.NoError(t, err)
	require.Equal(t, "k0ffee", ad.Checksum)
	require.Equal(t, KopiaChecksumType, ad.ChecksumType)
	require.EqualValues(t, 8192, ad.Size)

	args := e.read(t, "args.log")
	require.Contains(t, args, "repository connect filesystem --path=/srv/kopia-repo")
	require.Contains(t, args, "repository create filesystem --path=/srv/kopia-repo")
	require.Contains(t, args, "snapshot create "+e.resolvedRoot()+" --json --tags=server:"+snapTestServer+" --tags=backup:"+snapTestBackup)
	require.Contains(t, args, "--pin=featherpanel", "snapshots are pinned when no retention is configured")
	require.Contains(t, args, "--config-file="+filepath.Join(config.Get().System.RootDirectory, "kopia", "repository.config"))
	require.NotContains(t, args, snapTestSecret)
	require.Contains(t, e.read(t, "env.log"), "KOPIA_PASSWORD="+snapTestSecret)

	policy := strings.Split(strings.TrimSpace(e.read(t, "policy.log")), "\n")
	require.Len(t, policy, 2)
	require.Equal(t, e.resolvedRoot()+" --clear-ignore", policy[0])
	require.Equal(t, e.resolvedRoot()+" --add-ignore=/cache/ --add-ignore=/logs/a.log --add-ignore=/plugins/secret.yml", policy[1])
}

func TestKopiaGenerateIsInterruptedOnCancel(t *testing.T) {
	e := newSnapshotTestEnv(t, fakeKopia)
	require.NoError(t, os.WriteFile(filepath.Join(e.fake, "created"), nil, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(e.fake, "slow"), nil, 0o644))
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := NewKopia(nil, snapTestBackup, snapTestServer, "").Generate(ctx, e.fsys, "")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), 10*time.Second)
	require.Equal(t, "interrupted", strings.TrimSpace(e.read(t, "interrupted")))
}

const kopiaSnapshotsJSON = `[
 {"id":"k1","startTime":"2026-12-10T10:00:00Z","tags":{"tag:server":"` + snapTestServer + `","tag:backup":"` + snapTestBackup + `"},"pins":["featherpanel"],"stats":{"totalSize":10}},
 {"id":"k2","startTime":"2026-12-11T10:00:00Z","tags":{"tag:server":"` + snapTestServer + `","tag:backup":"` + snapTestBackup + `"},"stats":{"totalSize":20}},
 {"id":"k3","startTime":"2026-12-11T11:00:00Z","tags":{"tag:server":"` + snapTestServer + `","tag:backup":"` + snapTestOther + `"}}
]`

func TestKopiaRestoreRemoveAndTraversal(t *testing.T) {
	e := newSnapshotTestEnv(t, fakeKopia)
	require.NoError(t, os.WriteFile(filepath.Join(e.fake, "created"), nil, 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(config.Get().System.RootDirectory, "kopia"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(config.Get().System.RootDirectory, "kopia", "repository.config"), []byte("{}"), 0o600))
	snapshotList(t, e.fake, kopiaSnapshotsJSON)
	require.NoError(t, os.WriteFile(filepath.Join(e.fake, "dump.tar"), buildTar(t, []tarEntry{
		{name: "world/", typ: tar.TypeDir},
		{name: "world/level.dat", typ: tar.TypeReg, body: "lvl"},
		{name: "plugins/secret.yml", typ: tar.TypeReg, body: "x"},
	}), 0o644))

	b, err := LocateKopia(context.Background(), nil, snapTestBackup, snapTestServer)
	require.NoError(t, err)
	require.Equal(t, "k2", b.SnapshotID())
	b.SetRestoreFilter(func(p string, dir bool) bool { return p != "plugins/secret.yml" })
	var r restored
	require.NoError(t, b.Restore(context.Background(), nil, r.callback))
	require.Equal(t, map[string]string{"world": "dir", "world/level.dat": "lvl"}, r.entries)
	require.NotContains(t, e.read(t, "args.log"), "repository connect", "an existing connection is reused")

	var exported bytes.Buffer
	require.NoError(t, b.Export(context.Background(), &exported))
	require.Equal(t, e.read(t, "dump.tar"), exported.String())

	require.NoError(t, NewKopia(nil, snapTestBackup, snapTestServer, "").Remove())
	require.Equal(t, "k1\nk2", strings.TrimSpace(e.read(t, "deleted.log")))

	require.NoError(t, os.WriteFile(filepath.Join(e.fake, "dump.tar"), buildTar(t, []tarEntry{
		{name: "../../etc/passwd", typ: tar.TypeReg, body: "x"},
	}), 0o644))
	r = restored{}
	require.ErrorIs(t, b.Restore(context.Background(), nil, r.callback), ErrUnsafeArchiveEntry)
	require.Empty(t, r.entries)

	snapshotList(t, e.fake, "[]")
	require.ErrorIs(t, NewKopia(nil, snapTestBackup, snapTestServer, "").Remove(), os.ErrNotExist)
}

func TestKopiaRejectsPositionalRepositoryFlags(t *testing.T) {
	e := newSnapshotTestEnv(t, fakeKopia)
	cfg := config.Get()
	cfg.System.Backups.Kopia.RepositoryFlags = []string{"--path=/x", "positional"}
	config.Set(cfg)
	_, err := NewKopia(nil, snapTestBackup, snapTestServer, "").Generate(context.Background(), e.fsys, "")
	require.ErrorContains(t, err, "must start with --")
}

func TestSnapshotFeatureFlags(t *testing.T) {
	newSnapshotTestEnv(t, fakeRestic)
	require.True(t, ResticAvailable())
	require.True(t, KopiaAvailable())
	features := system.CurrentFeatures()
	require.True(t, features["backup_restic"])
	require.True(t, features["backup_kopia"])
	require.True(t, features["resumable_backup_upload"], "static features are still reported")

	cfg := config.Get()
	cfg.System.Backups.Restic.Binary = filepath.Join(t.TempDir(), "missing")
	cfg.System.Backups.Kopia.Password = ""
	config.Set(cfg)
	features = system.CurrentFeatures()
	require.False(t, features["backup_restic"], "a missing binary is not advertised")
	require.False(t, features["backup_kopia"], "an unconfigured repository is not advertised")
}

func TestSnapshotHelpers(t *testing.T) {
	require.Equal(t, `/srv/a\*b/\[x\]\?/c\\d`, escapeGlob(`/srv/a*b/[x]?/c\d`))
	require.Equal(t, "/logs/", kopiaIgnoreRule("logs/"))
	require.Equal(t, `/we\*ird name`, kopiaIgnoreRule("we*ird name"))
	require.Equal(t, `/srv/data/x\*y`, resticExcludePattern("/srv/data", "x*y"))
	require.Equal(t, "/srv/data/dir", resticExcludePattern("/srv/data", "dir/"))
	require.Equal(t, "/srv/data/a$$HOME", resticExcludePattern("/srv/data", "a$HOME"))
	require.Equal(t, "/tr\\ \\ ", kopiaIgnoreRule("tr  "))
	for in, want := range map[string]string{"a/b": "a/b", "/abs": "abs", "./x": "x", "a//b/": "a/b"} {
		got, ok := safeEntryName(in)
		require.True(t, ok, in)
		require.Equal(t, want, got, in)
	}
	for _, in := range []string{"../x", "a/../../x", "a/..", "x\x00y", `a\..\b`} {
		_, ok := safeEntryName(in)
		require.False(t, ok, in)
	}

	summary, msgs := parseResticBackupOutput([]byte("noise\n{\"message_type\":\"error\",\"error\":{\"message\":\"permission denied\"},\"item\":\"/x\"}\n{\"message_type\":\"summary\",\"snapshot_id\":\"s1\",\"total_bytes_processed\":7}\n"))
	require.NotNil(t, summary)
	require.Equal(t, "s1", summary.SnapshotID)
	require.EqualValues(t, 7, summary.TotalBytesProcessed)
	require.Equal(t, []string{"/x: permission denied"}, msgs)

	snap, err := parseKopiaSnapshot([]byte(`{"id":"z","stats":{"totalSize":3}}`))
	require.NoError(t, err)
	require.EqualValues(t, 3, snap.size())
	_, err = parseKopiaSnapshot([]byte("not json"))
	require.Error(t, err)
}

// realSnapshotTree writes files with names that need escaping in glob style
// patterns, so that the real tools are checked to match them literally.
func realSnapshotTree(t *testing.T, root string) {
	t.Helper()
	for name, content := range map[string]string{
		"server.properties":   "motd=hi",
		"world/level.dat":     strings.Repeat("L", 8192),
		"world/region/r.0.0":  strings.Repeat("R", 8192),
		"trailing ":           "trailing",
		"logs/latest.log":     "log",
		"logs/keep.log":       "keep",
		"x*y":                 "star",
		"xzy":                 "plain",
		"b[1]":                "bracket",
		"b1":                  "b1",
		"we*ird dir/inner":    "inner",
		"plugins/secret.yml":  "secret",
		"plugins/visible.yml": "visible",
		"dollar$HOME":         "dollar",
	} {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	require.NoError(t, os.Symlink("server.properties", filepath.Join(root, "link")))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "empty"), 0o755))
}

const realIgnore = "logs/*\n!logs/keep.log\nx*y\nb[1]\nwe*ird dir/\ndollar$HOME\n"

var realExpected = map[string]string{
	"server.properties":  "motd=hi",
	"world":              "dir",
	"world/level.dat":    strings.Repeat("L", 8192),
	"world/region":       "dir",
	"world/region/r.0.0": strings.Repeat("R", 8192),
	"logs":               "dir",
	"logs/keep.log":      "keep",
	// Ignore patterns follow gitignore: "x*y" also matches "xzy" and "b[1]"
	// is a character class matching "b1", so the literal names "b[1]" and
	// "trailing " are kept. The tools must match the excluded entries literally.
	"b[1]":                "bracket",
	"trailing ":           "trailing",
	"plugins":             "dir",
	"plugins/visible.yml": "visible",
	"link":                "link:server.properties",
	"empty":               "dir",
}

func requireSameEntries(t *testing.T, want, got map[string]string) {
	t.Helper()
	keys := func(m map[string]string) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	require.Equal(t, keys(want), keys(got))
	for k, v := range want {
		require.True(t, v == got[k], "content of %q differs", k)
	}
}

func realSnapshotConfig(t *testing.T) (string, *filesystem.Filesystem) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "server")
	realSnapshotTree(t, root)
	fsys, err := filesystem.New(root, 0, []string{"/plugins/secret.yml"})
	require.NoError(t, err)
	return root, fsys
}

func TestResticRealBinarySmoke(t *testing.T) {
	bin, err := exec.LookPath("restic")
	if err != nil {
		t.Skip("restic is not installed")
	}
	base := t.TempDir()
	config.Set(&config.Configuration{AuthenticationToken: "test-token", System: config.SystemConfiguration{
		RootDirectory: filepath.Join(base, "root"),
		TmpDirectory:  t.TempDir(),
		Backups: config.Backups{Restic: config.ResticBackups{
			Enabled: true, Binary: bin, Repository: filepath.Join(base, "repo"), Password: "smoke-pass",
			Host: "featherwings", AutoInit: true, Compression: "auto",
			Env: map[string]string{"RESTIC_CACHE_DIR": filepath.Join(base, "cache")},
		}},
	}})
	_, fsys := realSnapshotConfig(t)

	b := NewRestic(nil, snapTestBackup, snapTestServer, realIgnore)
	ad, err := b.Generate(context.Background(), fsys, realIgnore)
	require.NoError(t, err)
	require.Len(t, ad.Checksum, 64)
	require.Equal(t, ResticChecksumType, ad.ChecksumType)
	require.Greater(t, ad.Size, int64(12000))

	// A second backup of unchanged files adds no data and uses the first as parent.
	b2 := NewRestic(nil, snapTestOther, snapTestServer, realIgnore)
	_, err = b2.Generate(context.Background(), fsys, realIgnore)
	require.NoError(t, err)

	located, err := LocateRestic(context.Background(), nil, snapTestBackup, snapTestServer)
	require.NoError(t, err)
	require.Equal(t, ad.Checksum, located.SnapshotID())
	var r restored
	require.NoError(t, located.Restore(context.Background(), nil, r.callback))
	requireSameEntries(t, realExpected, r.entries)

	require.NoError(t, NewRestic(nil, snapTestBackup, snapTestServer, "").Remove())
	_, err = LocateRestic(context.Background(), nil, snapTestBackup, snapTestServer)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = LocateRestic(context.Background(), nil, snapTestOther, snapTestServer)
	require.NoError(t, err, "removing one backup keeps the others")
	require.NoError(t, ForgetResticServerSnapshots(context.Background(), snapTestServer))
	_, err = LocateRestic(context.Background(), nil, snapTestOther, snapTestServer)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestKopiaRealBinarySmoke(t *testing.T) {
	bin, err := exec.LookPath("kopia")
	if err != nil {
		t.Skip("kopia is not installed")
	}
	base := t.TempDir()
	config.Set(&config.Configuration{AuthenticationToken: "test-token", System: config.SystemConfiguration{
		RootDirectory: filepath.Join(base, "root"),
		TmpDirectory:  t.TempDir(),
		Backups: config.Backups{Kopia: config.KopiaBackups{
			Enabled: true, Binary: bin, RepositoryType: "filesystem",
			RepositoryFlags: []string{"--path=" + filepath.Join(base, "repo")},
			Password:        "smoke-pass-123", AutoCreate: true,
			Env: map[string]string{"KOPIA_CACHE_DIRECTORY": filepath.Join(base, "cache")},
		}},
	}})
	_, fsys := realSnapshotConfig(t)

	b := NewKopia(nil, snapTestBackup, snapTestServer, realIgnore)
	ad, err := b.Generate(context.Background(), fsys, realIgnore)
	require.NoError(t, err)
	require.NotEmpty(t, ad.Checksum)
	require.Equal(t, KopiaChecksumType, ad.ChecksumType)
	require.Greater(t, ad.Size, int64(12000))

	located, err := LocateKopia(context.Background(), nil, snapTestBackup, snapTestServer)
	require.NoError(t, err)
	require.Equal(t, ad.Checksum, located.SnapshotID())
	var r restored
	require.NoError(t, located.Restore(context.Background(), nil, r.callback))
	requireSameEntries(t, realExpected, r.entries)

	require.NoError(t, NewKopia(nil, snapTestBackup, snapTestServer, "").Remove())
	_, err = LocateKopia(context.Background(), nil, snapTestBackup, snapTestServer)
	require.ErrorIs(t, err, os.ErrNotExist)
}

var _ = errors.New
