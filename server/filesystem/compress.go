package filesystem

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	iofs "io/fs"
	"math"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"emperror.dev/errors"
	"github.com/klauspost/compress/zip"
	"github.com/mholt/archives"

	"github.com/mythicalltd/featherwings/internal/ufs"
	"github.com/mythicalltd/featherwings/server/filesystem/archiverext"
)

// CompressFiles compresses all the files matching the given paths in the
// specified directory. This function also supports passing nested paths to only
// compress certain files and folders when working in a larger directory. This
// effectively creates a local backup, but rather than ignoring specific files
// and folders, it takes an allow-list of files and folders.
//
// All paths are relative to the dir that is passed in as the first argument,
// and the compressed file will be placed at that location named
// `archive-{date}.tar.gz`.
func (fs *Filesystem) CompressFiles(ctx context.Context, dir string, name string, paths []string, extension string) (ufs.FileInfo, string, error) {
	var validPaths []string
	for _, file := range paths {
		if err := fs.isIgnoredCtx(ctx, path.Join(dir, file)); err == nil {
			validPaths = append(validPaths, file)
		}
	}

	// If there are no valid paths, return an error
	if len(validPaths) == 0 {
		return nil, "", fmt.Errorf("no valid files to compress")
	}

	// Normalize extension & assign MIME type
	extension = strings.ToLower(strings.TrimPrefix(extension, "."))
	var (
		ext      string
		mimetype string
	)
	switch extension {
	case "zip":
		ext = ".zip"
		mimetype = "application/zip"
	case "tar.gz", "tgz":
		ext = ".tar.gz"
		mimetype = "application/gzip"
	case "tar.bz2", "tbz2":
		ext = ".tar.bz2"
		mimetype = "application/x-bzip2"
	case "tar.xz", "txz":
		ext = ".tar.xz"
		mimetype = "application/x-xz"
	default:
		// fallback to tar.gz
		ext = ".tar.gz"
		mimetype = "application/gzip"
	}

	if name == "" {
		name = fmt.Sprintf("archive-%s%s", strings.ReplaceAll(time.Now().Format(time.RFC3339), ":", ""), ext)
	} else {
		dirfd, _, closeFd, err := fs.unixFS.SafePath(path.Join(dir, name) + ext)
		if err != nil {
			if closeFd != nil {
				closeFd()
			}
			return nil, "", err
		}
		if closeFd != nil {
			defer closeFd()
		}

		name, err = fs.findCopySuffix(dirfd, name, ext)
		if err != nil {
			return nil, "", err
		}
	}

	destPath := path.Join(dir, name)

	files, err := fs.filesForArchive(ctx, dir, validPaths, extension != "zip")
	if err != nil {
		return nil, "", err
	}
	if len(files) == 0 {
		return nil, "", fmt.Errorf("no valid files to compress")
	}

	// Never write into an existing file, such as an archive created by another
	// request within the same second.
	f, err := fs.unixFS.OpenFile(destPath, ufs.O_WRONLY|ufs.O_CREATE|ufs.O_EXCL, 0o644)
	if err != nil {
		return nil, "", err
	}

	// Count every write to the archive against the disk limit as it happens, so
	// that archives being created at the same time cannot each use all the space
	// that is left.
	cw := newQuotaFile(fs, f, 0)
	fail := func(err error) (ufs.FileInfo, string, error) {
		_ = cw.Close()
		_ = fs.unixFS.Remove(destPath)
		return nil, "", err
	}

	// Call the correct archiver
	var format archives.Archiver
	switch extension {
	case "zip":
		format = archives.Zip{}
	case "tar.bz2", "tbz2":
		format = archives.CompressedArchive{Compression: archives.Bz2{}, Archival: archives.Tar{}}
	case "tar.xz", "txz":
		format = archives.CompressedArchive{Compression: archives.Xz{}, Archival: archives.Tar{}}
	default: // tar.gz and fallback
		format = archives.CompressedArchive{Compression: archives.Gz{}, Archival: archives.Tar{}}
	}
	// The archivers write their last bytes when they are closed and drop the error
	// of that, so check for failed writes separately.
	w := &errWriter{w: cw}
	err = format.Archive(ctx, w, files)
	if werr := w.Err(); werr != nil {
		err = werr
	}
	if err != nil {
		return fail(err)
	}

	info, err := cw.Stat()
	if err != nil {
		return fail(err)
	}
	if err := cw.Close(); err != nil {
		_ = fs.unixFS.Remove(destPath)
		return nil, "", err
	}
	return info, mimetype, nil
}

// filesForArchive returns the files to add to an archive for the given paths,
// which are relative to dir, including everything inside directories.
//
// The server can change its files at any time, so a path that was checked here can
// be a symlink by the time it is read. Files are therefore only ever opened
// through the server's filesystem, which does not follow one, and never by their
// path on the host. Symlinks are stored as links.
//
// Named pipes are added without content if pipes is true and left out otherwise.
// Sockets and devices are always left out.
func (fs *Filesystem) filesForArchive(ctx context.Context, dir string, paths []string, pipes bool) ([]archives.FileInfo, error) {
	var files []archives.FileInfo
	seen := make(map[string]struct{})
	for _, p := range paths {
		// A trailing slash would prefix entries with an extra folder.
		name := path.Clean(strings.TrimRight(filepath.ToSlash(p), "/"))
		base := path.Join("/", dir, name)
		if err := fs.walkForArchive(ctx, base, func(dirfd int, entry, relative string, d ufs.DirEntry) error {
			full := path.Join(base, relative)
			if _, ok := seen[full]; ok {
				return nil
			}
			seen[full] = struct{}{}

			nameInArchive := path.Join(name, relative)
			// The contents of dir itself were selected, which go at the top of the archive.
			if nameInArchive == "." {
				return nil
			}
			// Skip denylisted files inside selected folders, not only the top-level paths.
			check := full
			if d.IsDir() {
				check += "/"
			}
			if fs.isIgnoredCtx(ctx, check) != nil {
				return nil
			}

			info, err := d.Info()
			if err != nil {
				return err
			}
			file := archives.FileInfo{FileInfo: info, NameInArchive: nameInArchive}
			switch mode := info.Mode(); {
			case mode.IsDir():
			case mode.IsRegular():
				file.Open = func() (iofs.File, error) {
					return fs.unixFS.Open(full)
				}
			case mode&iofs.ModeSymlink != 0:
				if file.LinkTarget, err = fs.unixFS.Readlinkat(dirfd, entry); err != nil {
					return err
				}
			case mode&iofs.ModeNamedPipe != 0 && pipes:
			default:
				return nil
			}
			files = append(files, file)
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// walkForArchive calls fn for p and everything inside it. Files that are deleted
// in the meantime are skipped, but p itself has to exist.
func (fs *Filesystem) walkForArchive(ctx context.Context, p string, fn walkFunc) error {
	dirfd, name, closeFd, err := fs.unixFS.SafePath(p)
	defer closeFd()
	if err != nil {
		return err
	}
	return fs.unixFS.WalkDirat(dirfd, name, func(dirfd int, name, relative string, d ufs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err == nil {
			err = fn(dirfd, name, relative, d)
		}
		if relative != "." && errors.Is(err, ufs.ErrNotExist) {
			return nil
		}
		return err
	})
}

// errWriter remembers the first error returned by a writer, for code that writes
// to it but does not report every error.
type errWriter struct {
	w io.Writer

	mu  sync.Mutex
	err error
}

func (w *errWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.w.Write(p)
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, err
}

// Err returns the first error, if there was one.
func (w *errWriter) Err() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

// openArchiveFS opens an on-disk archive as an io/fs.FS. The caller must invoke cleanup
// when finished to close the backing file descriptor.
func (fs *Filesystem) openArchiveFS(ctx context.Context, archivePath string) (_ iofs.FS, cleanup func(), err error) {
	cleanup = func() {}

	f, err := fs.unixFS.Open(archivePath)
	if err != nil {
		return nil, cleanup, err
	}
	cleanup = func() { _ = f.Close() }

	if isLzip(f) {
		cleanup()
		return nil, func() {}, newFilesystemError(ErrCodeUnknownArchive, archives.NoMatch)
	}

	format, _, err := archives.Identify(ctx, filepath.Base(archivePath), f)
	if err != nil && !errors.Is(err, archives.NoMatch) {
		cleanup()
		return nil, func() {}, err
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, func() {}, err
	}

	info, err := f.Stat()
	if err != nil {
		cleanup()
		return nil, func() {}, err
	}

	if format == nil {
		cleanup()
		return nil, func() {}, archives.NoMatch
	}

	switch ff := format.(type) {
	case archives.Zip:
		zr, err := zip.NewReader(f, info.Size())
		if err != nil {
			cleanup()
			return nil, func() {}, err
		}
		// Use a deduplicating FS: stdlib/klauspost zip.Reader rejects archives
		// with duplicate entry names (e.g. shaded jars with multiple LICENSE files).
		return archiverext.NewZipFS(zr), cleanup, nil
	case archives.Extraction:
		afs := &archives.ArchiveFS{
			Stream:  io.NewSectionReader(f, 0, info.Size()),
			Format:  ff,
			Context: ctx,
		}
		return afs, cleanup, nil
	case archives.Compression:
		return archiverext.FileFS{File: f, Compression: ff}, cleanup, nil
	}

	cleanup()
	return nil, func() {}, archives.NoMatch
}

// maxArchiveEntryNameLength is the longest name an entry in an archive can have,
// which matches the longest path that can be created on Linux.
const maxArchiveEntryNameLength = 4096

// isLzip reports whether the file starts with the lzip magic number.
func isLzip(r io.ReaderAt) bool {
	var magic [4]byte
	n, _ := r.ReadAt(magic[:], 0)
	return n == len(magic) && string(magic[:]) == "LZIP"
}

// SpaceAvailableForDecompression looks through a given archive and determines
// if decompressing it would put the server over its allocated disk space limit.
//
// The entries are read one at a time rather than opening the archive as a file
// system, which is much faster for large archives.
func (fs *Filesystem) SpaceAvailableForDecompression(ctx context.Context, dir string, file string) error {
	// Don't waste time trying to determine this if we know the server will have the space for
	// it since there is no limit.
	if fs.MaxDisk() <= 0 {
		return nil
	}

	f, err := fs.unixFS.Open(filepath.Join(dir, file))
	if err != nil {
		return err
	}
	defer f.Close()

	if isLzip(f) {
		return newFilesystemError(ErrCodeUnknownArchive, archives.NoMatch)
	}

	format, _, err := archives.Identify(ctx, filepath.Base(file), f)
	if err != nil && !errors.Is(err, archives.NoMatch) {
		return err
	}
	// Reset the file reader.
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}

	var size int64
	add := func(name string, n int64) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if len(name) > maxArchiveEntryNameLength || len(filepath.Join(dir, name)) > maxArchiveEntryNameLength {
			return errors.New("filesystem: archive contains an entry with a name that is too long")
		}
		if n <= 0 {
			return nil
		}
		if n > math.MaxInt64-size {
			return newFilesystemError(ErrCodeDiskSpace, nil)
		}
		size += n
		if !fs.unixFS.CanFit(size) {
			return newFilesystemError(ErrCodeDiskSpace, nil)
		}
		return nil
	}

	switch ff := format.(type) {
	case archives.Zip:
		// The sizes can be read straight from the central directory of a zip.
		reader, err := zip.NewReader(f, info.Size())
		if err != nil {
			return err
		}
		for _, e := range reader.File {
			if e.UncompressedSize64 > math.MaxInt64 {
				return newFilesystemError(ErrCodeDiskSpace, nil)
			}
			if err := add(e.Name, int64(e.UncompressedSize64)); err != nil {
				return err
			}
		}
		return nil
	case archives.Extraction:
		return ff.Extract(ctx, io.NewSectionReader(f, 0, info.Size()), func(ctx context.Context, e archives.FileInfo) error {
			return add(e.NameInArchive, e.Size())
		})
	case archives.Compression:
		// A single compressed file is checked against the disk limit as it is
		// decompressed, since its size is not known until then.
		return add(file, info.Size())
	}
	return newFilesystemError(ErrCodeUnknownArchive, archives.NoMatch)
}

// DecompressFile will decompress a file in a given directory by using the
// archiver tool to infer the file type and go from there. This will walk over
// all the files within the given archive and ensure that there is not a
// zip-slip attack being attempted by validating that the final path is within
// the server data directory.
func (fs *Filesystem) DecompressFile(ctx context.Context, dir string, file string) error {
	f, err := fs.unixFS.Open(filepath.Join(dir, file))
	if err != nil {
		return err
	}
	defer f.Close()

	if isLzip(f) {
		return newFilesystemError(ErrCodeUnknownArchive, archives.NoMatch)
	}

	// Identify the type of archive we are dealing with.
	format, input, err := archives.Identify(ctx, filepath.Base(file), f)
	if err != nil {
		if errors.Is(err, archives.NoMatch) {
			return newFilesystemError(ErrCodeUnknownArchive, err)
		}
		return err
	}

	return fs.extractStream(ctx, extractStreamOptions{
		FileName:  file,
		Directory: dir,
		Format:    format,
		Reader:    input,
	})
}

// ExtractTransfer extracts the archive of a server that is being transferred to
// this node into the server's directory. Every file is kept, including ones the
// denylist would refuse, since they are the server's own files.
func (fs *Filesystem) ExtractTransfer(ctx context.Context, r io.Reader) error {
	format, input, err := archives.Identify(ctx, "archive.tar.gz", r)
	if err != nil {
		if errors.Is(err, archives.NoMatch) {
			return newFilesystemError(ErrCodeUnknownArchive, err)
		}
		return err
	}
	return fs.extractStream(ctx, extractStreamOptions{
		Directory:    "/",
		Format:       format,
		Reader:       input,
		KeepDenylist: true,
		KeepDirModes: true,
	})
}

// decompressedName returns the name a single compressed file is written to. The
// suffix of the format is removed whatever its case. A file without it, such as
// a gzipped "level.dat", gets a new name: writing to the file that is being read
// would destroy it.
func decompressedName(name, ext string) string {
	if n := len(name) - len(ext); ext != "" && n > 0 && strings.EqualFold(name[n:], ext) && !strings.HasSuffix(name[:n], "/") {
		return name[:n]
	}
	return name + ".decompressed"
}

type extractStreamOptions struct {
	// The directory to extract the archive to.
	Directory string
	// File name of the archive.
	FileName string
	// Format of the archive.
	Format archives.Format
	// Reader for the archive.
	Reader io.Reader
	// KeepDenylist extracts files the denylist would otherwise skip.
	KeepDenylist bool
	// KeepDirModes gives directories the mode stored in the archive once
	// everything is extracted. Directories are made 0755 while extracting so
	// their own files can be written into them.
	KeepDirModes bool
}

func (fs *Filesystem) extractStream(ctx context.Context, opts extractStreamOptions) error {
	// See if it's a compressed archive, such as TAR or a ZIP
	ex, ok := opts.Format.(archives.Extractor)
	if !ok {
		// If not, check if it's a single-file compression, such as
		// .log.gz, .sql.gz, and so on
		de, ok := opts.Format.(archives.Decompressor)
		if !ok {
			return nil
		}

		p := filepath.Join(opts.Directory, decompressedName(opts.FileName, opts.Format.Extension()))

		// Make sure it's not ignored
		if err := fs.isIgnoredCtx(ctx, p); err != nil {
			return nil
		}

		reader, err := de.OpenReader(opts.Reader)
		if err != nil {
			return err
		}
		defer reader.Close()

		// Write the file, counting each write against the disk limit. The file is
		// removed if it does not fit.
		if _, err := fs.WriteFrom(p, reader); err != nil {
			return wrapError(err, opts.FileName)
		}
		return nil
	}

	// Decompress and extract archive
	dirModes := make(map[string]ufs.FileMode)
	if err := ex.Extract(ctx, opts.Reader, func(ctx context.Context, f archives.FileInfo) error {
		p := filepath.Join(opts.Directory, f.NameInArchive)
		if len(p) > maxArchiveEntryNameLength {
			return errors.New("filesystem: archive contains an entry with a name that is too long")
		}
		// If it is ignored, just don't do anything with the entry and skip over it.
		if !opts.KeepDenylist {
			if err := fs.IsIgnored(p); err != nil {
				return nil
			}
		}
		// Entries the requesting user may not access are skipped, and so are
		// links that would point at one.
		if u := UserIgnoreFromContext(ctx); u != nil {
			if u.Matches(p) {
				return nil
			}
			if f.Mode()&iofs.ModeSymlink != 0 && f.LinkTarget != "" && u.Matches(linkTargetPath(p, f.LinkTarget)) {
				return nil
			}
		}
		// Create directories explicitly; an empty one has no file to create it
		// implicitly and would otherwise be dropped during extraction.
		if f.IsDir() {
			if err := fs.mkdirAll(p, 0o755); err != nil {
				return wrapError(err, opts.FileName)
			}
			// The server's root directory keeps the mode Wings gives it.
			if opts.KeepDirModes && filepath.Clean(p) != filepath.Clean(opts.Directory) {
				dirModes[p] = f.Mode().Perm()
			}
			return nil
		}
		if f.Mode()&iofs.ModeSymlink != 0 {
			if f.LinkTarget == "" {
				return nil
			}
			if err := fs.mkdirAll(filepath.Dir(p), 0o755); err != nil {
				return wrapError(err, opts.FileName)
			}
			if err := fs.Symlink(f.LinkTarget, p); err != nil && !errors.Is(err, ufs.ErrExist) {
				return wrapError(err, opts.FileName)
			}
			return nil
		}
		// Hard links, devices and other special files are not extracted.
		if !f.Mode().IsRegular() {
			return nil
		}
		if h, ok := f.Header.(*tar.Header); ok && h.Typeflag == tar.TypeLink {
			return nil
		}
		r, err := f.Open()
		if err != nil {
			return err
		}
		defer r.Close()
		if err := fs.Write(p, r, f.Size(), f.Mode()); err != nil {
			return wrapError(err, opts.FileName)
		}
		// Update the file modification time to the one set in the archive.
		if err := fs.Chtimes(p, f.ModTime(), f.ModTime()); err != nil {
			return wrapError(err, opts.FileName)
		}
		return nil
	}); err != nil {
		return err
	}
	return fs.applyDirModes(dirModes, opts.FileName)
}

// applyDirModes sets the given directory modes, deepest directory first so a
// read-only parent does not get in the way of changing its children.
func (fs *Filesystem) applyDirModes(modes map[string]ufs.FileMode, archive string) error {
	paths := make([]string, 0, len(modes))
	for p := range modes {
		paths = append(paths, p)
	}
	sort.Slice(paths, func(i, j int) bool {
		di, dj := strings.Count(paths[i], "/"), strings.Count(paths[j], "/")
		if di != dj {
			return di > dj
		}
		return paths[i] > paths[j]
	})
	for _, p := range paths {
		if err := fs.Chmod(p, modes[p]); err != nil {
			return wrapError(err, archive)
		}
	}
	return nil
}
