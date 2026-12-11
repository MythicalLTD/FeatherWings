package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path"
	"strings"
	"syscall"
	"time"

	"emperror.dev/errors"
)

// RestoreFilter reports whether an entry of a backup may be written back to
// the server. p is relative to the server root and dir is true for
// directories. Adapters that implement RestoreFilterer skip entries the filter
// refuses, so a restore never writes to paths on the egg denylist.
type RestoreFilter func(p string, dir bool) bool

// RestoreFilterer is implemented by adapters that accept a RestoreFilter.
type RestoreFilterer interface {
	SetRestoreFilter(RestoreFilter)
}

// Exporter is implemented by adapters that can stream the contents of a
// backup as an uncompressed tar archive.
type Exporter interface {
	Export(ctx context.Context, w io.Writer) error
}

// ErrUnsafeArchiveEntry is returned when a backup holds an entry whose name
// would resolve outside of the server root.
var ErrUnsafeArchiveEntry = errors.Sentinel("backup: archive entry resolves outside of the server root")

// snapshotCommandGrace is how long a backup tool gets to stop after it was
// interrupted before it is killed.
var snapshotCommandGrace = 30 * time.Second

// maxCommandOutput caps the stderr kept from a backup tool for error messages.
const maxCommandOutput = 64 * 1024

// cliCommand describes one run of a backup tool. Secrets are only ever passed
// through env, never as arguments, and the tool is started without a shell.
type cliCommand struct {
	binary string
	args   []string
	env    []string
	dir    string
	stdout io.Writer
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	max int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return strings.TrimSpace(string(t.buf)) }

// run starts the command and waits for it. When ctx is canceled the tool is
// sent SIGINT so it can release repository locks, and killed if it has not
// exited after snapshotCommandGrace.
func (c cliCommand) run(ctx context.Context) (stdout []byte, stderr string, err error) {
	cmd := exec.CommandContext(ctx, c.binary, c.args...)
	cmd.Env = c.env
	cmd.Dir = c.dir
	cmd.Cancel = func() error {
		return cmd.Process.Signal(syscall.SIGINT)
	}
	cmd.WaitDelay = snapshotCommandGrace
	var out bytes.Buffer
	errBuf := &tailBuffer{max: maxCommandOutput}
	if c.stdout != nil {
		cmd.Stdout = c.stdout
	} else {
		cmd.Stdout = &out
	}
	cmd.Stderr = errBuf
	err = cmd.Run()
	if ctx.Err() != nil && err != nil {
		err = errors.WithStack(ctx.Err())
	}
	return out.Bytes(), errBuf.String(), err
}

// exitCode returns the exit status of a finished command, or -1.
func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// buildToolEnv returns the daemon environment without the given keys, followed
// by the extra variables (skipping empty values).
func buildToolEnv(drop []string, extra map[string]string, set ...[2]string) []string {
	keys := append([]string(nil), drop...)
	for k := range extra {
		keys = append(keys, k)
	}
	env := filterEnvKeys(os.Environ(), keys...)
	for k, v := range extra {
		if strings.TrimSpace(k) == "" || strings.ContainsAny(k, "=\x00") {
			continue
		}
		env = append(env, k+"="+v)
	}
	for _, kv := range set {
		if kv[1] == "" {
			continue
		}
		env = append(env, kv[0]+"="+kv[1])
	}
	return env
}

// safeEntryName cleans the name of an archive entry and reports whether it
// stays inside the server root. Absolute names are treated as relative to the
// root; names with ".." segments or NUL bytes are refused.
func safeEntryName(name string) (string, bool) {
	if strings.ContainsRune(name, 0) {
		return "", false
	}
	for _, seg := range strings.Split(strings.ReplaceAll(name, "\\", "/"), "/") {
		if seg == ".." {
			return "", false
		}
	}
	cleaned := strings.TrimPrefix(path.Clean("/"+name), "/")
	return cleaned, true
}

// restoreTarStream walks an uncompressed tar stream and passes every entry to
// callback. Entries are checked before anything is written: a name that leaves
// the server root stops the restore with ErrUnsafeArchiveEntry, and entries the
// filter refuses are skipped. Symlinks are handed to the callback as links (the
// server filesystem decides whether their target may be created) and never
// followed here.
func restoreTarStream(ctx context.Context, r io.Reader, filter RestoreFilter, callback RestoreCallback) error {
	tr := tar.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return errors.WithStack(err)
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.Wrap(err, "backup: failed to read snapshot archive")
		}
		name, ok := safeEntryName(hdr.Name)
		if !ok {
			return errors.Wrap(ErrUnsafeArchiveEntry, hdr.Name)
		}
		if name == "" {
			continue
		}
		dir := hdr.Typeflag == tar.TypeDir
		if filter != nil && !filter(name, dir) {
			continue
		}
		hdr.Name = name
		info := hdr.FileInfo()
		if err := callback(name, info, io.NopCloser(tr)); err != nil {
			return err
		}
	}
}

// escapeGlob escapes the characters glob style matchers treat specially, so
// that a path is matched literally.
func escapeGlob(p string) string {
	var b strings.Builder
	for _, r := range p {
		switch r {
		case '*', '?', '[', ']', '\\', '{', '}':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// isUnderRoot reports whether p is root or inside it.
func isUnderRoot(root, p string) bool {
	root = path.Clean(root)
	p = path.Clean(p)
	return p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/")
}
