package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"emperror.dev/errors"
)

// renameFile is replaced in tests.
var renameFile = os.Rename

// writeFileAtomic replaces the file at p without ever leaving a partly written
// one behind: the data goes to a temporary file beside it, which is then renamed
// over it. Symlinks are followed, and an existing file keeps its mode and owner.
//
// The file is written in place when it cannot be replaced, which is the case
// when it is bind-mounted on its own into a container.
func writeFileAtomic(p string, b []byte) error {
	target := p
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		target = resolved
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	} else if _, lerr := os.Lstat(p); lerr == nil {
		// A symlink to a file that does not exist yet.
		return os.WriteFile(p, b, 0o600)
	}

	tmp, err := os.CreateTemp(filepath.Dir(target), ".config-*.yml.tmp")
	if err != nil {
		if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS) {
			return os.WriteFile(target, b, 0o600)
		}
		return err
	}
	// Fails once the file has been renamed, which is fine.
	defer os.Remove(tmp.Name())

	if err := writeTemp(tmp, target, b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := renameFile(tmp.Name(), target); err != nil {
		if errors.Is(err, syscall.EBUSY) {
			return os.WriteFile(target, b, 0o600)
		}
		return err
	}
	return nil
}

func writeTemp(tmp *os.File, target string, b []byte) error {
	mode := fs.FileMode(0o600)
	if st, err := os.Stat(target); err == nil {
		mode = st.Mode().Perm()
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			// Only root can give a file away. Do not widen who can read it when
			// the owner could not be kept.
			if err := tmp.Chown(int(sys.Uid), int(sys.Gid)); err != nil {
				mode = 0o600
			}
		}
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		return err
	}
	return tmp.Sync()
}
