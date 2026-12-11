package filesystem

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"emperror.dev/errors"
	"github.com/apex/log"

	"github.com/mythicalltd/featherwings/internal/ufs"
)

// Checks if the given file or path is in the server's file denylist. If so, an Error
// is returned, otherwise nil is returned.
func (fs *Filesystem) IsIgnored(paths ...string) error {
	for _, p := range paths {
		// TODO: update logic to use unixFS
		//
		// Match against the cleaned path the filesystem will use. A trailing slash is
		// kept so that it still matches patterns for directories.
		cleaned := path.Clean("/" + filepath.ToSlash(p))
		if strings.HasSuffix(p, "/") && cleaned != "/" {
			cleaned += "/"
		}
		if fs.denylist.MatchesPath(cleaned) {
			return errors.WithStack(&Error{code: ErrCodeDenylistFile, path: p, resolved: p})
		}
	}
	return nil
}

// IsIgnoredTree is IsIgnored for renaming or moving from to to, where from may
// be a directory. Moving a directory moves everything inside it, so every entry
// under from is checked both where it is now and where it would end up under
// to. Otherwise renaming "plugins" would move a denylisted "plugins/secret.yml"
// out of its protected path, and renaming a directory onto "plugins" would put
// a file at that path.
//
// A symlink is moved rather than followed, so a link to a directory is checked
// as a single entry.
func (fs *Filesystem) IsIgnoredTree(from, to string) error {
	if err := fs.IsIgnored(from, to); err != nil {
		return err
	}
	from = path.Clean("/" + filepath.ToSlash(from))
	to = path.Clean("/" + filepath.ToSlash(to))
	if from == "/" {
		return nil
	}
	return fs.checkTree(from, from, to)
}

// checkTree walks the directory dir and returns a denylist error if, for any
// entry under it, the same relative path is denylisted under a or under b. It
// does nothing if dir does not exist or is not a directory: a missing path
// fails in the rename itself, and anything other than a directory was checked
// as a single entry already.
func (fs *Filesystem) checkTree(dir, a, b string) error {
	st, err := fs.unixFS.Lstat(dir)
	if err != nil {
		if errors.Is(err, ufs.ErrNotExist) || errors.Is(err, ufs.ErrNotDirectory) {
			return nil
		}
		return errors.Wrap(err, "server/filesystem: failed to stat directory")
	}
	if !st.IsDir() {
		return nil
	}
	dirfd, name, closeFd, err := fs.unixFS.SafePath(dir)
	defer closeFd()
	if err != nil {
		if errors.Is(err, ufs.ErrNotExist) {
			return nil
		}
		return err
	}
	return fs.unixFS.WalkDirat(dirfd, name, func(_ int, _, relative string, d ufs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, ufs.ErrNotExist) {
				return nil
			}
			return err
		}
		pa, pb := path.Join(a, relative), path.Join(b, relative)
		// A directory is matched with a trailing slash, so that a denylist
		// entry for a directory ("config/") applies to it, also when it is empty.
		if d != nil && d.IsDir() {
			pa, pb = pa+"/", pb+"/"
		}
		return fs.IsIgnored(pa, pb)
	})
}

// IsIgnoredEntry is IsIgnored for a path that may be a directory: a directory is
// also checked in its directory form, which is what a denylist entry such as
// "config/" matches.
func (fs *Filesystem) IsIgnoredEntry(p string) error {
	if err := fs.IsIgnored(p); err != nil {
		return err
	}
	if st, err := fs.unixFS.Lstat(p); err == nil && st.IsDir() {
		return fs.IsIgnored(strings.TrimRight(p, "/") + "/")
	}
	return nil
}

// checkNoDenylisted returns a denylist error if p, or anything inside it when
// it is a directory, is on the denylist.
func (fs *Filesystem) checkNoDenylisted(p string) error {
	if err := fs.IsIgnored(p); err != nil {
		return err
	}
	p = path.Clean("/" + filepath.ToSlash(p))
	if p == "/" {
		return nil
	}
	return fs.checkTree(p, p, p)
}

// afterRenameCheck and afterRenameMove, when set by a test, run just before and
// just after CheckedRename's rename, to stand in for another request changing
// the tree at that moment.
var afterRenameCheck, afterRenameMove func()

// maxRestoreAttempts is how many "<name>.restored-<random>" names undoRename
// tries before giving up.
const maxRestoreAttempts = 8

// CheckedRename renames from to to for a user request, enforcing the denylist
// on both paths and on everything inside a directory being moved.
//
// Renames made this way are serialized, so one rename cannot change a
// directory another has checked but not yet moved. Other writes, such as an
// upload into the directory, are not, so once the rename is done the moved
// tree is checked again; if something denylisted turns up it is moved back
// and a denylist error is returned.
func (fs *Filesystem) CheckedRename(from, to string) error {
	fs.renameMu.Lock()
	defer fs.renameMu.Unlock()

	if err := fs.IsIgnoredTree(from, to); err != nil {
		return err
	}
	if afterRenameCheck != nil {
		afterRenameCheck()
	}
	if err := fs.Rename(from, to); err != nil {
		return err
	}
	if afterRenameMove != nil {
		afterRenameMove()
	}

	from = path.Clean("/" + filepath.ToSlash(from))
	to = path.Clean("/" + filepath.ToSlash(to))
	if from == to {
		return nil
	}
	verr := fs.checkTree(to, from, to)
	if verr == nil {
		return nil
	}
	if err := fs.undoRename(to, from); err != nil {
		log.WithFields(log.Fields{"from": from, "to": to, "error": err}).
			Error("server/filesystem: failed to undo a rename that moved a denylisted file")
		return errors.Wrap(err, "server/filesystem: failed to undo a rename that moved a denylisted file")
	}
	return verr
}

// undoRename moves to back to from. If something has been put at from since
// the rename, it is left alone and to is moved beside it as
// "<from>.restored-<random>" instead, so that to is always cleared. The suffix
// is random so that the names cannot all be taken in advance.
func (fs *Filesystem) undoRename(to, from string) error {
	err := fs.Rename(to, from)
	for i := 0; i < maxRestoreAttempts && errors.Is(err, os.ErrExist); i++ {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		err = fs.Rename(to, restoredName(from, hex.EncodeToString(b)))
	}
	return err
}

// maxNameBytes is the longest name most filesystems accept for one path element.
const maxNameBytes = 255

// restoredName returns "<from>.restored-<suffix>" with the name of from cut
// short where needed, so that the result is a name the filesystem accepts.
func restoredName(from, suffix string) string {
	tail := ".restored-" + suffix
	dir, base := path.Split(from)
	for len(base)+len(tail) > maxNameBytes {
		_, size := utf8.DecodeLastRuneInString(base)
		base = base[:len(base)-size]
	}
	return dir + base + tail
}
