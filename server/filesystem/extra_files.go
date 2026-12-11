package filesystem

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"context"
	"io"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"emperror.dev/errors"
	"github.com/klauspost/pgzip"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/internal/ufs"
)

// ErrNotDirectory is returned when a directory was expected but the path is
// something else.
var ErrNotDirectory = errors.New("filesystem: path is not a directory")

// ErrNotRegularFile is returned when a regular file was expected.
var ErrNotRegularFile = errors.New("filesystem: path is not a regular file")

// ErrLinesLimit is returned by ReadLines when the scan or content limit is hit.
var ErrLinesLimit = errors.New("filesystem: line read exceeds maximum scan or content size")

// ErrLinesInvalidUTF8 is returned by ReadLines when the selected lines are not
// valid UTF-8.
var ErrLinesInvalidUTF8 = errors.New("filesystem: selected lines are not valid UTF-8")

// ErrSymlinkOutsideRoot is returned when a symlink target or link path would
// point outside of the server root.
var ErrSymlinkOutsideRoot = errors.New("filesystem: symlink path is outside of the server root")

// ErrSymlinkExists is returned when the link path already exists.
var ErrSymlinkExists = errors.New("filesystem: destination already exists")

// ErrTooManyEntries is returned when a directory walk visits more entries than
// allowed.
var ErrTooManyEntries = errors.New("filesystem: directory contains too many entries to analyze")

// cleanAbs returns p as a clean, slash separated path starting at the server
// root.
func cleanAbs(p string) string {
	return path.Clean("/" + filepath.ToSlash(p))
}

// containedJoin joins rel onto the clean absolute directory base. An absolute
// rel is taken from the server root. It returns false when a relative path
// climbs above the server root, rather than silently clamping it.
func containedJoin(base, rel string) (string, bool) {
	rel = filepath.ToSlash(rel)
	if strings.HasPrefix(rel, "/") {
		return path.Clean(rel), true
	}
	joined := path.Clean(strings.TrimPrefix(base, "/") + "/" + rel)
	if strings.TrimPrefix(base, "/") == "" {
		joined = path.Clean(rel)
	}
	if joined == ".." || strings.HasPrefix(joined, "../") {
		return "", false
	}
	if joined == "." {
		return "/", true
	}
	return "/" + joined, true
}

// renamedInfo overrides the name reported by a FileInfo.
type renamedInfo struct {
	ufs.FileInfo
	name string
}

func (r renamedInfo) Name() string { return r.name }

// WithName returns a copy of the Stat reporting the given name.
func (s Stat) WithName(name string) Stat {
	s.FileInfo = renamedInfo{FileInfo: s.FileInfo, name: name}
	return s
}

// StatEntry returns metadata for p without following a final symlink and
// without opening anything other than regular files. Denylisted paths are
// reported as denylist errors.
func (fs *Filesystem) StatEntry(p string) (Stat, error) {
	p = cleanAbs(p)
	if err := fs.IsIgnored(p); err != nil {
		return Stat{}, err
	}
	fi, err := fs.unixFS.Lstat(p)
	if err != nil {
		if errors.Is(err, ufs.ErrNotExist) {
			return Stat{}, newFilesystemError(ErrNotExist, err)
		}
		return Stat{}, err
	}
	switch {
	case fi.IsDir():
		if err := fs.IsIgnored(strings.TrimRight(p, "/") + "/"); err != nil && p != "/" {
			return Stat{}, err
		}
		return Stat{FileInfo: fi, Mimetype: "inode/directory"}, nil
	case fi.Mode()&ufs.ModeSymlink != 0:
		return Stat{FileInfo: fi, Mimetype: "inode/symlink"}, nil
	case fi.Mode().IsRegular():
		st, err := fs.Stat(p)
		if err != nil {
			return Stat{FileInfo: fi, Mimetype: "application/octet-stream"}, nil
		}
		return st, nil
	default:
		return Stat{FileInfo: fi, Mimetype: "application/octet-stream"}, nil
	}
}

// CreateSymlink creates the symlink link, relative to the directory root,
// pointing at target. Both the link and the target must stay inside the server
// root, the target must exist, and neither may be on the denylist, including
// anything inside a target directory. The link is written as a relative path
// so it resolves the same way inside and outside of the container.
func (fs *Filesystem) CreateSymlink(root, link, target string) error {
	if strings.TrimSpace(link) == "" || strings.TrimSpace(target) == "" {
		return errors.New("filesystem: link and target are required")
	}
	root = cleanAbs(root)
	linkPath, ok := containedJoin(root, link)
	if !ok || linkPath == "/" {
		return ErrSymlinkOutsideRoot
	}
	parent := path.Dir(linkPath)
	targetPath, ok := containedJoin(parent, target)
	if !ok {
		return ErrSymlinkOutsideRoot
	}

	if err := fs.IsIgnored(linkPath, linkPath+"/"); err != nil {
		return err
	}
	if targetPath == "/" {
		// checkNoDenylisted skips the root, but a link to it exposes it all.
		if err := fs.checkTree("/", "/", "/"); err != nil {
			return err
		}
	} else if err := fs.checkNoDenylisted(targetPath); err != nil {
		return err
	}
	if targetPath != "/" {
		if err := fs.IsIgnored(targetPath + "/"); err != nil {
			return err
		}
	}

	pst, err := fs.unixFS.Stat(parent)
	if err != nil {
		if errors.Is(err, ufs.ErrNotExist) {
			return newFilesystemError(ErrNotExist, err)
		}
		return err
	}
	if !pst.IsDir() {
		return ErrNotDirectory
	}
	if _, err := fs.unixFS.Lstat(targetPath); err != nil {
		if errors.Is(err, ufs.ErrNotExist) {
			return newFilesystemError(ErrNotExist, err)
		}
		return err
	}
	if _, err := fs.unixFS.Lstat(linkPath); err == nil {
		return ErrSymlinkExists
	} else if !errors.Is(err, ufs.ErrNotExist) {
		return err
	}

	contents, err := filepath.Rel(parent, targetPath)
	if err != nil {
		return err
	}
	if err := fs.unixFS.Symlink(filepath.ToSlash(contents), linkPath); err != nil {
		if errors.Is(err, ufs.ErrExist) {
			return ErrSymlinkExists
		}
		return err
	}
	return nil
}

// LinesResult is the result of ReadLines.
type LinesResult struct {
	StartLine *uint64 `json:"start_line"`
	EndLine   *uint64 `json:"end_line"`
	Content   string  `json:"content"`
	EOF       bool    `json:"eof"`
}

// ReadLines returns lines start through end (one based, inclusive) of the file
// at p. At most maxScan bytes are read and at most maxContent bytes returned.
func (fs *Filesystem) ReadLines(p string, start, end uint64, maxContent, maxScan int) (*LinesResult, error) {
	p = cleanAbs(p)
	if err := fs.IsIgnored(p); err != nil {
		return nil, err
	}
	fi, err := fs.unixFS.Lstat(p)
	if err != nil {
		if errors.Is(err, ufs.ErrNotExist) {
			return nil, newFilesystemError(ErrNotExist, err)
		}
		return nil, err
	}
	// Only follow a symlink once ufs has resolved it inside the root; refuse
	// anything that is not a regular file so a named pipe is never opened.
	if fi.Mode()&ufs.ModeSymlink != 0 {
		if fi, err = fs.unixFS.Stat(p); err != nil {
			return nil, newFilesystemError(ErrNotExist, err)
		}
	}
	if fi.IsDir() {
		return nil, newFilesystemError(ErrCodeIsDirectory, nil)
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrNotRegularFile
	}
	f, _, err := fs.File(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLines(f, start, end, maxContent, maxScan)
}

func readLines(r io.Reader, start, end uint64, maxContent, maxScan int) (*LinesResult, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	var (
		res     LinesResult
		content strings.Builder
		cur     uint64 = 1
		scanned int
	)
	for {
		chunk, err := br.ReadSlice('\n')
		scanned += len(chunk)
		if scanned > maxScan {
			return nil, ErrLinesLimit
		}
		if len(chunk) > 0 && cur >= start && cur <= end {
			content.Write(chunk)
			if content.Len() > maxContent {
				return nil, ErrLinesLimit
			}
			if res.StartLine == nil {
				v := cur
				res.StartLine = &v
			}
			v := cur
			res.EndLine = &v
		}
		if len(chunk) > 0 && chunk[len(chunk)-1] == '\n' {
			if cur >= end {
				if _, perr := br.Peek(1); perr == io.EOF {
					res.EOF = true
				}
				break
			}
			cur++
		}
		if err == io.EOF {
			res.EOF = true
			break
		}
		if err != nil && err != bufio.ErrBufferFull {
			return nil, err
		}
	}
	res.Content = content.String()
	if !utf8.ValidString(res.Content) {
		return nil, ErrLinesInvalidUTF8
	}
	return &res, nil
}

// DirectoryUsage is the size of the files directly inside a directory.
type DirectoryUsage struct {
	Path string
	Size int64
}

const (
	largestDirectoriesMin = 10
	largestDirectoriesMax = 50
)

// LargestDirectories walks dir and returns the directories whose own files
// take up the most space, relative to dir. Denylisted entries are skipped and
// the walk stops with ErrTooManyEntries after maxEntries entries.
func (fs *Filesystem) LargestDirectories(ctx context.Context, dir string, maxEntries int) ([]DirectoryUsage, error) {
	dir = cleanAbs(dir)
	if dir != "/" {
		if err := fs.IsIgnored(dir, dir+"/"); err != nil {
			return nil, err
		}
	}
	st, err := fs.unixFS.Stat(dir)
	if err != nil {
		if errors.Is(err, ufs.ErrNotExist) {
			return nil, newFilesystemError(ErrNotExist, err)
		}
		return nil, err
	}
	if !st.IsDir() {
		return nil, ErrNotDirectory
	}

	dirfd, name, closeFd, err := fs.unixFS.SafePath(strings.TrimPrefix(dir, "/"))
	defer closeFd()
	if err != nil {
		return nil, err
	}

	sizes := make(map[string]int64)
	var visited int
	err = fs.unixFS.WalkDirat(dirfd, name, func(_ int, _, relative string, d ufs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, ufs.ErrNotExist) {
				return nil
			}
			return err
		}
		if relative == "." {
			return nil
		}
		visited++
		if visited > maxEntries {
			return ErrTooManyEntries
		}
		if visited%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		full := path.Join(dir, relative)
		if d.IsDir() {
			if fs.IsIgnored(full, full+"/") != nil {
				return ufs.SkipDir
			}
			return nil
		}
		if fs.IsIgnored(full) != nil || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		parent := path.Dir(relative)
		if parent == "." {
			// Files directly in dir belong to dir itself, which is not reported.
			return nil
		}
		sizes[parent] += info.Size()
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	entries := make([]DirectoryUsage, 0, len(sizes))
	var total int64
	for p, size := range sizes {
		if size <= 0 {
			continue
		}
		entries = append(entries, DirectoryUsage{Path: p, Size: size})
		total += size
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Size == entries[j].Size {
			return entries[i].Path < entries[j].Path
		}
		return entries[i].Size > entries[j].Size
	})

	// Keep the directories making up 90% of the space, bounded to a sensible
	// number of entries.
	threshold := total / 10 * 9
	var cumulative int64
	cutoff := len(entries)
	for i, e := range entries {
		cumulative += e.Size
		if cumulative >= threshold {
			cutoff = i + 1
			break
		}
	}
	if cutoff < largestDirectoriesMin {
		cutoff = largestDirectoriesMin
	}
	if cutoff > largestDirectoriesMax {
		cutoff = largestDirectoriesMax
	}
	if cutoff > len(entries) {
		cutoff = len(entries)
	}
	return entries[:cutoff], nil
}

// DirectoryArchiveFormat is a format a directory can be streamed as.
type DirectoryArchiveFormat string

const (
	DirectoryArchiveTar   DirectoryArchiveFormat = "tar"
	DirectoryArchiveTarGz DirectoryArchiveFormat = "tar_gz"
	DirectoryArchiveZip   DirectoryArchiveFormat = "zip"
)

// ParseDirectoryArchiveFormat parses an archive format name, defaulting to
// tar_gz when v is empty.
func ParseDirectoryArchiveFormat(v string) (DirectoryArchiveFormat, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "tar_gz", "tar.gz", "tgz", "targz":
		return DirectoryArchiveTarGz, true
	case "tar":
		return DirectoryArchiveTar, true
	case "zip":
		return DirectoryArchiveZip, true
	}
	return "", false
}

// Extension returns the file extension for the format.
func (f DirectoryArchiveFormat) Extension() string {
	switch f {
	case DirectoryArchiveTar:
		return "tar"
	case DirectoryArchiveZip:
		return "zip"
	default:
		return "tar.gz"
	}
}

// MimeType returns the content type for the format.
func (f DirectoryArchiveFormat) MimeType() string {
	switch f {
	case DirectoryArchiveTar:
		return "application/x-tar"
	case DirectoryArchiveZip:
		return "application/zip"
	default:
		return "application/gzip"
	}
}

// CheckStreamableDirectory returns an error unless dir is a directory that may
// be streamed.
func (fs *Filesystem) CheckStreamableDirectory(dir string) error {
	dir = cleanAbs(dir)
	if dir != "/" {
		if err := fs.IsIgnored(dir, dir+"/"); err != nil {
			return err
		}
	}
	st, err := fs.unixFS.Stat(dir)
	if err != nil {
		if errors.Is(err, ufs.ErrNotExist) {
			return newFilesystemError(ErrNotExist, err)
		}
		return err
	}
	if !st.IsDir() {
		return ErrNotDirectory
	}
	return nil
}

type archiveEntryWriter interface {
	add(name string, fi ufs.FileInfo, link string) (io.Writer, error)
	Close() error
}

type tarEntryWriter struct {
	tw *tar.Writer
	gw io.WriteCloser
}

func (t *tarEntryWriter) add(name string, fi ufs.FileInfo, link string) (io.Writer, error) {
	h, err := tar.FileInfoHeader(fi, link)
	if err != nil {
		return nil, err
	}
	h.Name = name
	if fi.IsDir() {
		h.Name += "/"
	}
	// Keep host user and group names out of the archive.
	h.Uname, h.Gname = "", ""
	if err := t.tw.WriteHeader(h); err != nil {
		return nil, err
	}
	return t.tw, nil
}

func (t *tarEntryWriter) Close() error {
	err := t.tw.Close()
	if t.gw != nil {
		if gerr := t.gw.Close(); err == nil {
			err = gerr
		}
	}
	return err
}

type zipEntryWriter struct {
	zw *zip.Writer
}

func (z *zipEntryWriter) add(name string, fi ufs.FileInfo, link string) (io.Writer, error) {
	h, err := zip.FileInfoHeader(fi)
	if err != nil {
		return nil, err
	}
	h.Name = name
	if fi.IsDir() {
		h.Name += "/"
		h.Method = zip.Store
	} else if fi.Mode()&ufs.ModeSymlink != 0 {
		h.Method = zip.Store
	} else {
		h.Method = zip.Deflate
	}
	w, err := z.zw.CreateHeader(h)
	if err != nil {
		return nil, err
	}
	if link != "" {
		if _, err := io.WriteString(w, link); err != nil {
			return nil, err
		}
	}
	return w, nil
}

func (z *zipEntryWriter) Close() error { return z.zw.Close() }

// StreamDirectory writes the directory dir to w as an archive in the given
// format, without buffering the archive. Symlinks are stored as links and
// never followed, special files are skipped, and denylisted entries are left
// out. The archive is written as it is created, so a failure part way through
// leaves w with a truncated archive.
func (fs *Filesystem) StreamDirectory(ctx context.Context, dir string, format DirectoryArchiveFormat, w io.Writer) error {
	dir = cleanAbs(dir)
	if err := fs.CheckStreamableDirectory(dir); err != nil {
		return err
	}

	var aw archiveEntryWriter
	switch format {
	case DirectoryArchiveZip:
		aw = &zipEntryWriter{zw: zip.NewWriter(w)}
	case DirectoryArchiveTar:
		aw = &tarEntryWriter{tw: tar.NewWriter(w)}
	default:
		level := pgzip.BestSpeed
		switch config.Get().System.Backups.CompressionLevel {
		case "none":
			level = pgzip.NoCompression
		case "best_compression":
			level = pgzip.BestCompression
		}
		gw, err := pgzip.NewWriterLevel(w, level)
		if err != nil {
			return err
		}
		aw = &tarEntryWriter{tw: tar.NewWriter(gw), gw: gw}
	}

	dirfd, name, closeFd, err := fs.unixFS.SafePath(strings.TrimPrefix(dir, "/"))
	defer closeFd()
	if err != nil {
		_ = aw.Close()
		return err
	}

	buf := make([]byte, 128*1024)
	walkErr := fs.unixFS.WalkDirat(dirfd, name, func(dfd int, n, relative string, d ufs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, ufs.ErrNotExist) {
				return nil
			}
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if relative == "." {
			return nil
		}
		full := path.Join(dir, relative)
		if d.IsDir() {
			if fs.isIgnoredCtx(ctx, full, full+"/") != nil {
				return ufs.SkipDir
			}
		} else if fs.isIgnoredCtx(ctx, full) != nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if errors.Is(err, ufs.ErrNotExist) {
				return nil
			}
			return err
		}
		mode := info.Mode()
		switch {
		case mode.IsDir():
			_, err := aw.add(relative, info, "")
			return err
		case mode&ufs.ModeSymlink != 0:
			target, err := fs.unixFS.Readlinkat(dfd, n)
			if err != nil {
				return nil
			}
			_, err = aw.add(relative, info, filepath.ToSlash(target))
			return err
		case mode.IsRegular():
			f, err := fs.unixFS.OpenFileat(dfd, n, ufs.O_RDONLY, 0)
			if err != nil {
				if errors.Is(err, ufs.ErrNotExist) {
					return nil
				}
				return err
			}
			defer f.Close()
			ew, err := aw.add(relative, info, "")
			if err != nil {
				return err
			}
			// Copy exactly the size recorded in the header, padding a file
			// that shrank meanwhile so the archive stays well formed.
			written, err := io.CopyBuffer(ew, io.LimitReader(f, info.Size()), buf)
			if err != nil {
				return err
			}
			if written < info.Size() {
				if _, err := io.CopyN(ew, zeroReader{}, info.Size()-written); err != nil {
					return err
				}
			}
			return nil
		default:
			return nil
		}
	})
	closeErr := aw.Close()
	if walkErr != nil {
		return walkErr
	}
	return closeErr
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}
