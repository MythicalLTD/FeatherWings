package filesystem

import (
	"context"
	"path"
	"sort"
	"strings"
	"time"

	"emperror.dev/errors"
	ignore "github.com/sabhiram/go-gitignore"

	"github.com/mythicalltd/featherwings/internal/ufs"
)

// BackupSelection describes which entries of a server directory a snapshot
// based backup adapter (restic, kopia) should leave out. Paths are relative to
// the server root, use forward slashes and never start with a slash.
type BackupSelection struct {
	// Excluded is the smallest set of paths that covers every left out entry.
	// A directory is listed, with a trailing slash, when nothing inside it is
	// kept; otherwise the individual entries are listed.
	Excluded []string
	// Files is the number of entries that are kept.
	Files int
}

// SelectBackupEntries walks the server directory and applies the same rules
// the local archive uses: a file is left out when it matches the gitignore
// style ignore list. Entries on the egg denylist are left out as well. The walk
// never follows symlinks, and it stops as soon as ctx is canceled.
func (fs *Filesystem) SelectBackupEntries(ctx context.Context, ignoreList string) (*BackupSelection, error) {
	var matcher *ignore.GitIgnore
	var budget *ignoreMatchBudget
	if strings.TrimSpace(ignoreList) != "" {
		m, err := compileIgnore(ignoreList)
		if err != nil {
			return nil, errors.WrapIf(err, "filesystem: unable to compile backup ignore patterns")
		}
		matcher = m
		budget = newIgnoreMatchBudget(ignorePatternCount(ignoreList))
	}

	dirfd, name, closeFd, err := fs.unixFS.SafePath("")
	defer closeFd()
	if err != nil {
		return nil, err
	}

	var excluded []string
	// kept holds every directory that contains at least one kept entry.
	kept := map[string]struct{}{}
	keep := func(rel string) {
		for dir := path.Dir(rel); dir != "." && dir != "/"; dir = path.Dir(dir) {
			if _, ok := kept[dir]; ok {
				return
			}
			kept[dir] = struct{}{}
		}
	}
	files := 0
	// children counts the entries seen in each directory, to find empty ones.
	children := map[string]int{}
	var dirs []string

	err = fs.unixFS.WalkDirat(dirfd, name, func(_ int, _, relative string, d ufs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, ufs.ErrNotExist) {
				return nil
			}
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if relative == "." || relative == "" {
			return nil
		}
		rel := strings.TrimPrefix(path.Clean("/"+relative), "/")
		children[path.Dir(rel)]++
		if d.IsDir() {
			if fs.denylist != nil && fs.denylist.MatchesPath("/"+rel+"/") {
				excluded = append(excluded, rel+"/")
				return ufs.SkipDir
			}
			dirs = append(dirs, rel)
			return nil
		}
		skip := fs.denylist != nil && fs.denylist.MatchesPath("/"+rel)
		if !skip && matcher != nil {
			start := time.Now()
			skip = matcher.MatchesPath(rel)
			if err := budget.track(time.Since(start)); err != nil {
				return err
			}
		}
		if skip {
			excluded = append(excluded, rel)
			return nil
		}
		files++
		keep(rel)
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Empty directories are kept unless they are ignored themselves.
	for _, rel := range dirs {
		if children[rel] > 0 {
			continue
		}
		if matcher != nil && (matcher.MatchesPath(rel) || matcher.MatchesPath(rel+"/")) {
			excluded = append(excluded, rel+"/")
			continue
		}
		files++
		kept[rel] = struct{}{}
		keep(rel)
	}

	// Collapse left out entries into their highest directory that keeps nothing.
	seen := map[string]struct{}{}
	out := make([]string, 0, len(excluded))
	for _, e := range excluded {
		isDir := strings.HasSuffix(e, "/")
		target := strings.TrimSuffix(e, "/")
		for dir := path.Dir(target); dir != "." && dir != "/"; dir = path.Dir(dir) {
			if _, ok := kept[dir]; ok {
				break
			}
			target = dir
			isDir = true
		}
		if isDir {
			target += "/"
		}
		if _, ok := seen[target]; ok {
			continue
		}
		seen[target] = struct{}{}
		out = append(out, target)
	}
	sort.Strings(out)
	// Drop entries already covered by an excluded parent directory.
	final := out[:0]
	for _, e := range out {
		covered := false
		for dir := path.Dir(strings.TrimSuffix(e, "/")); dir != "." && dir != "/"; dir = path.Dir(dir) {
			if _, ok := seen[dir+"/"]; ok {
				covered = true
				break
			}
		}
		if !covered {
			final = append(final, e)
		}
	}
	return &BackupSelection{Excluded: final, Files: files}, nil
}
