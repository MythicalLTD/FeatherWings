package schedules

import (
	"bytes"
	"context"
	"io"
	"os"
	"path"
	"strings"

	"emperror.dev/errors"

	"github.com/mythicalltd/featherwings/internal/ufs"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

// Usage is the current resource usage of a server, in percent of its limits.
// A value is 0 when the server has no limit for it.
type Usage struct {
	CPUPercent    float64
	MemoryPercent float64
	DiskPercent   float64
}

// Target is the server a schedule runs against.
type Target interface {
	ID() string
	Name() string
	// State returns the process state: offline, starting, running or stopping.
	State() string
	Usage() Usage
	SendCommand(command string) error
	Power(ctx context.Context, action string) error
	// Backup creates a backup with the given adapter and ignore list and
	// returns its UUID.
	Backup(ctx context.Context, adapter, ignore string) (string, error)
	// SubscribeConsole returns a channel with console output lines. The
	// returned function stops the subscription; it may be called more than once.
	SubscribeConsole() (<-chan string, func())
	// RecentConsole returns up to n of the most recent console lines.
	RecentConsole(n int) []string
	Files() FileOps
	// Publish sends an event to the websocket listeners of the server.
	Publish(event string, payload any)
}

// FileOps are the file actions schedule steps can take. Every path is
// relative to the server root and refused when it is on the egg denylist.
type FileOps interface {
	Read(p string, max int64) ([]byte, error)
	Write(p string, content []byte, appendMode bool) error
	Copy(src, dst string, overwrite bool) error
	Delete(paths []string, useTrash bool) error
	Compress(ctx context.Context, root string, files []string, name, extension string) (string, error)
}

// MaxFileBytes caps the size of a file read or written by a step.
const MaxFileBytes = 8 * 1024 * 1024

// ErrFileTooLarge is returned when a file is larger than MaxFileBytes.
var ErrFileTooLarge = errors.Sentinel("schedules: file is too large")

// FilesystemOps implements FileOps on a server filesystem.
type FilesystemOps struct {
	FS    *filesystem.Filesystem
	Trash filesystem.TrashLimits
	// OnChange is called with the path of every file that was changed.
	OnChange func(p string)
}

func cleanPath(p string) string {
	return path.Clean("/" + strings.TrimSpace(p))
}

func (f FilesystemOps) changed(p string) {
	if f.OnChange != nil {
		f.OnChange(p)
	}
}

func (f FilesystemOps) Read(p string, max int64) ([]byte, error) {
	p = cleanPath(p)
	if err := f.FS.IsIgnored(p); err != nil {
		return nil, err
	}
	file, st, err := f.FS.File(p)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if st.IsDir() {
		return nil, errors.New("schedules: path is a directory")
	}
	if max <= 0 || max > MaxFileBytes {
		max = MaxFileBytes
	}
	if st.Size() > max {
		return nil, ErrFileTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, ErrFileTooLarge
	}
	return b, nil
}

func (f FilesystemOps) Write(p string, content []byte, appendMode bool) error {
	p = cleanPath(p)
	if p == "/" {
		return errors.New("schedules: a file path is required")
	}
	if err := f.FS.IsIgnored(p); err != nil {
		return err
	}
	if appendMode {
		existing, err := f.Read(p, MaxFileBytes)
		if err != nil && !isNotExist(err) {
			return err
		}
		content = append(existing, content...)
	}
	if len(content) > MaxFileBytes {
		return ErrFileTooLarge
	}
	if err := f.FS.Write(p, bytes.NewReader(content), int64(len(content)), 0o644); err != nil {
		return err
	}
	f.changed(p)
	return nil
}

func (f FilesystemOps) Copy(src, dst string, overwrite bool) error {
	src, dst = cleanPath(src), cleanPath(dst)
	if err := f.FS.IsIgnored(src, dst); err != nil {
		return err
	}
	if src == dst {
		return errors.New("schedules: source and destination are the same")
	}
	if !overwrite {
		if _, err := f.FS.Stat(dst); err == nil {
			return errors.New("schedules: destination already exists")
		}
	}
	b, err := f.Read(src, MaxFileBytes)
	if err != nil {
		return err
	}
	if err := f.FS.Write(dst, bytes.NewReader(b), int64(len(b)), 0o644); err != nil {
		return err
	}
	f.changed(dst)
	return nil
}

func (f FilesystemOps) Delete(paths []string, useTrash bool) error {
	clean := make([]string, 0, len(paths))
	for _, p := range paths {
		p = cleanPath(p)
		if p == "/" {
			return errors.New("schedules: refusing to delete the server root")
		}
		if err := f.FS.IsIgnoredEntry(p); err != nil {
			return err
		}
		clean = append(clean, p)
	}
	if useTrash {
		rel := make([]string, len(clean))
		for i, p := range clean {
			rel[i] = strings.TrimPrefix(p, "/")
		}
		if err := f.FS.MoveFilesToTrash("/", rel, f.Trash); err != nil {
			return err
		}
	} else {
		for _, p := range clean {
			// Denylisted entries inside a directory are left in place.
			if err := f.FS.SafeDeleteRecursively(p); err != nil {
				return err
			}
		}
	}
	for _, p := range clean {
		f.changed(p)
	}
	return nil
}

func isNotExist(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, ufs.ErrNotExist) || filesystem.IsErrorCode(err, filesystem.ErrNotExist)
}

func (f FilesystemOps) Compress(ctx context.Context, root string, files []string, name, extension string) (string, error) {
	root = cleanPath(root)
	for _, file := range files {
		if err := f.FS.IsIgnoredEntry(path.Join(root, file)); err != nil {
			return "", err
		}
	}
	if name != "" {
		if err := f.FS.IsIgnored(path.Join(root, name)); err != nil {
			return "", err
		}
	}
	info, _, err := f.FS.CompressFiles(ctx, root, name, files, extension)
	if err != nil {
		return "", err
	}
	return path.Join(root, info.Name()), nil
}
