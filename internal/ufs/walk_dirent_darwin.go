//go:build darwin

// SPDX-License-Identifier: BSD-2-Clause

package ufs

import (
	"path/filepath"
	"strings"
)

// entryPath returns the path of the entry relative to the filesystem root.
//
// The stored path is relative to wherever the listing or walk started, so it
// is only root-relative when that was the root itself. The directory fd gives
// the absolute path of the directory that holds the entry, which is turned
// back into a root-relative path here. If the directory path cannot be read,
// the stored path is used as a fallback.
func (de dirent) entryPath() string {
	dir, err := fdPath(de.dirfd)
	if err != nil {
		return de.path
	}
	rel, err := filepath.Rel(de.fs.basePath, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return de.path
	}
	if rel == "." {
		return de.name
	}
	return filepath.Join(rel, de.name)
}

// info resolves the entry by path instead of using the stored directory fd.
//
// On Darwin, unix.Getdirentries is a user-space simulation that uses
// fdopendir/readdir_r/closedir and manipulates the directory fd's seek offset
// via lseek to track position (see x/sys/unix syscall_darwin.go). This
// manipulation can leave the directory fd in a state where subsequent fstatat
// calls return EBADF. Using the path-based approach avoids this by opening a
// fresh directory fd for each stat call via safePath.
func (de dirent) info() (FileInfo, error) {
	return de.fs.Lstat(de.entryPath())
}

// open resolves the entry by path instead of using the stored directory fd.
// See info() for why this is necessary on Darwin.
func (de dirent) open() (File, error) {
	return de.fs.OpenFile(de.entryPath(), O_RDONLY, 0)
}
