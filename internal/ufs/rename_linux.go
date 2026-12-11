//go:build linux

package ufs

import (
	"errors"

	"golang.org/x/sys/unix"
)

// renameNoReplace renames oldname to newname with renameat2(RENAME_NOREPLACE),
// so that the rename itself refuses to replace anything that was created at
// newname after the caller checked that it was free. On kernels or filesystems
// without the flag it falls back to renameat.
func renameNoReplace(olddirfd int, oldname string, newdirfd int, newname string) error {
	err := ignoringEINTR(func() error {
		return unix.Renameat2(olddirfd, oldname, newdirfd, newname, unix.RENAME_NOREPLACE)
	})
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
		return ignoringEINTR(func() error {
			return unix.Renameat(olddirfd, oldname, newdirfd, newname)
		})
	}
	return err
}
