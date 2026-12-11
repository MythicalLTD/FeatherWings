//go:build !linux

package ufs

import "golang.org/x/sys/unix"

// renameNoReplace is renameat on platforms without renameat2. The caller's
// check that newname does not exist is all that stops it being replaced.
func renameNoReplace(olddirfd int, oldname string, newdirfd int, newname string) error {
	return ignoringEINTR(func() error {
		return unix.Renameat(olddirfd, oldname, newdirfd, newname)
	})
}
