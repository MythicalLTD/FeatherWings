package router

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"emperror.dev/errors"
	"github.com/gin-gonic/gin"

	"github.com/mythicalltd/featherwings/router/middleware"
	"github.com/mythicalltd/featherwings/router/tokens"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

func abortWithError(c *gin.Context, status int, message string) {
	c.AbortWithStatusJSON(status, gin.H{"error": message})
}

// postServerInstallAbort stops a running installation for the server.
// @Summary Abort server installation
// @Tags Servers
// @Param server path string true "Server identifier"
// @Success 202 {object} map[string]interface{}
// @Failure 409 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/install/abort [post]
func postServerInstallAbort(c *gin.Context) {
	s := ExtractServer(c)
	if !s.AbortInstall() {
		abortWithError(c, http.StatusConflict, "server is not installing")
		return
	}
	c.JSON(http.StatusAccepted, gin.H{})
}

// postServerBackupAbort stops a backup while it is being created.
// @Summary Abort server backup
// @Tags Backups
// @Param server path string true "Server identifier"
// @Param backup path string true "Backup identifier"
// @Success 200 {object} map[string]interface{}
// @Failure 409 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/backup/{backup}/abort [post]
func postServerBackupAbort(c *gin.Context) {
	s := ExtractServer(c)
	id, ok := parseBackupUuid(c, c.Param("backup"))
	if !ok {
		return
	}
	if !s.AbortBackup(id) {
		abortWithError(c, http.StatusConflict, "backup is not being created")
		return
	}
	c.JSON(http.StatusOK, gin.H{})
}

// downloadArchiveName returns an ASCII file name for a directory archive.
func downloadArchiveName(dir string, format filesystem.DirectoryArchiveFormat) string {
	name := path.Base(path.Clean("/" + dir))
	if name == "/" || name == "." || name == "" {
		name = "server"
	}
	var b strings.Builder
	for _, r := range name {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	return b.String() + "." + format.Extension()
}

// getDownloadDirectory streams a directory as an archive using a signed file
// download token.
// @Summary Download directory
// @Tags Downloads
// @Produce application/gzip
// @Produce application/x-tar
// @Produce application/zip
// @Param token query string true "Signed download token"
// @Param archive_format query string false "Archive format" Enums(tar_gz,tar,zip)
// @Success 200 {file} file
// @Failure 404 {object} ErrorResponse
// @Router /download/directory [get]
func getDownloadDirectory(c *gin.Context) {
	manager := middleware.ExtractManager(c)
	token := tokens.FilePayload{}
	if err := tokens.ParseToken([]byte(c.Query("token")), &token); err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}
	s, ok := manager.Get(token.ServerUuid)
	if !ok || token.Denylisted() || !token.HasScope(tokens.FileDownload) {
		abortWithError(c, http.StatusNotFound, "The requested resource was not found on this server.")
		return
	}
	userIgnore := userIgnoreForToken(s.ID(), token.UserUuid, token.IssuedAt, token.IgnoredFiles)
	if userIgnore.Matches(token.FilePath) {
		abortUserIgnored(c)
		return
	}
	formatName := c.Query("archive_format")
	if formatName == "" {
		formatName = c.Query("format")
	}
	format, ok := filesystem.ParseDirectoryArchiveFormat(formatName)
	if !ok {
		abortWithError(c, http.StatusBadRequest, "unsupported archive format")
		return
	}
	if err := s.Filesystem().CheckStreamableDirectory(token.FilePath); err != nil {
		if errors.Is(err, filesystem.ErrNotDirectory) {
			abortWithError(c, http.StatusNotFound, "directory not found")
			return
		}
		middleware.CaptureAndAbort(c, err)
		return
	}
	middleware.ClearDeadlines(c)

	c.Header("Content-Disposition", "attachment; filename="+strconv.Quote(downloadArchiveName(token.FilePath, format)))
	c.Header("Content-Type", format.MimeType())
	c.Header("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)
	if c.Request.Method == http.MethodHead {
		return
	}
	if err := s.Filesystem().StreamDirectory(filesystem.WithUserIgnore(c.Request.Context(), userIgnore), token.FilePath, format, c.Writer); err != nil {
		// The response has started, so the client sees a truncated archive.
		s.Log().WithField("error", err).WithField("path", token.FilePath).Warn("failed to stream directory download")
		_ = c.Error(err)
	}
}

const (
	fileLinesMax        = 10_000
	fileLinesMaxContent = 1024 * 1024
	fileLinesMaxScan    = 64 * 1024 * 1024
)

// getServerFileLines returns a range of lines from a file.
// @Summary Read file lines
// @Tags Server Files
// @Produce json
// @Param server path string true "Server identifier"
// @Param file query string true "File path"
// @Param start_line query int true "First line, one based and inclusive"
// @Param end_line query int true "Last line, inclusive"
// @Param max_size query int false "Maximum bytes of content to return"
// @Success 200 {object} filesystem.LinesResult
// @Security NodeToken
// @Router /api/servers/{server}/files/lines [get]
func getServerFileLines(c *gin.Context) {
	s := ExtractServer(c)
	start, err1 := strconv.ParseUint(c.Query("start_line"), 10, 64)
	end, err2 := strconv.ParseUint(c.Query("end_line"), 10, 64)
	if err1 != nil || err2 != nil || start == 0 || end < start {
		abortWithError(c, http.StatusBadRequest, "invalid line range")
		return
	}
	if end-start >= fileLinesMax {
		abortWithError(c, http.StatusBadRequest, "line range exceeds maximum allowed lines")
		return
	}
	maxContent := fileLinesMaxContent
	if v := c.Query("max_size"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			abortWithError(c, http.StatusBadRequest, "invalid max_size")
			return
		}
		if n < uint64(maxContent) {
			maxContent = int(n)
		}
	}
	file := c.Query("file")
	if strings.TrimSpace(file) == "" {
		abortWithError(c, http.StatusBadRequest, "file is required")
		return
	}
	res, err := s.Filesystem().ReadLines(file, start, end, maxContent, fileLinesMaxScan)
	if err != nil {
		switch {
		case errors.Is(err, filesystem.ErrLinesLimit):
			abortWithError(c, http.StatusRequestEntityTooLarge, "line read exceeds maximum scan or content size")
		case errors.Is(err, filesystem.ErrLinesInvalidUTF8):
			abortWithError(c, http.StatusExpectationFailed, "selected lines are not valid UTF-8")
		case errors.Is(err, filesystem.ErrNotRegularFile):
			abortWithError(c, http.StatusBadRequest, "Cannot perform that action: not a regular file.")
		default:
			middleware.CaptureAndAbort(c, err)
		}
		return
	}
	c.JSON(http.StatusOK, res)
}

// ServerFilesStatRequest is the body of POST /files/stat.
type ServerFilesStatRequest struct {
	Root  string   `json:"root"`
	Files []string `json:"files" binding:"required"`
}

const fileStatMaxEntries = 1000

// postServerFilesStat returns metadata for several files. Missing and
// denylisted entries are left out of the response.
// @Summary Stat files
// @Tags Server Files
// @Accept json
// @Produce json
// @Param server path string true "Server identifier"
// @Param payload body ServerFilesStatRequest true "Files"
// @Success 200 {object} map[string]interface{}
// @Security NodeToken
// @Router /api/servers/{server}/files/stat [post]
func postServerFilesStat(c *gin.Context) {
	s := ExtractServer(c)
	var data ServerFilesStatRequest
	if err := c.BindJSON(&data); err != nil {
		return
	}
	if len(data.Files) > fileStatMaxEntries {
		abortWithError(c, http.StatusBadRequest, fmt.Sprintf("at most %d files may be requested at once", fileStatMaxEntries))
		return
	}
	entries := make([]*filesystem.Stat, 0, len(data.Files))
	for _, raw := range data.Files {
		if raw == "" {
			continue
		}
		st, err := s.Filesystem().StatEntry(path.Join("/", data.Root, raw))
		if err != nil {
			continue
		}
		st = st.WithName(raw)
		entries = append(entries, &st)
	}
	c.JSON(http.StatusOK, gin.H{"entries": entries})
}

const largestDirectoriesMaxEntries = 2_000_000

// getServerLargestDirectories returns the directories using the most space.
// @Summary Largest directories
// @Tags Server Files
// @Produce json
// @Param server path string true "Server identifier"
// @Param directory query string false "Directory to analyze"
// @Success 200 {array} filesystem.Stat
// @Security NodeToken
// @Router /api/servers/{server}/files/largest-directories [get]
func getServerLargestDirectories(c *gin.Context) {
	s := ExtractServer(c)
	dir := path.Clean("/" + c.Query("directory"))
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Minute)
	defer cancel()
	usage, err := s.Filesystem().LargestDirectories(ctx, dir, largestDirectoriesMaxEntries)
	if err != nil {
		switch {
		case errors.Is(err, filesystem.ErrNotDirectory):
			abortWithError(c, http.StatusExpectationFailed, "path is not a directory")
		case errors.Is(err, filesystem.ErrTooManyEntries):
			abortWithError(c, http.StatusExpectationFailed, "directory contains too many entries to analyze")
		case errors.Is(err, context.DeadlineExceeded):
			abortWithError(c, http.StatusRequestTimeout, "directory analysis took too long")
		default:
			middleware.CaptureAndAbort(c, err)
		}
		return
	}
	out := make([]*filesystem.Stat, 0, len(usage))
	for _, u := range usage {
		st, err := s.Filesystem().StatEntry(path.Join(dir, u.Path))
		if err != nil {
			continue
		}
		size := u.Size
		st.DirectorySize = &size
		st = st.WithName(u.Path)
		out = append(out, &st)
	}
	c.JSON(http.StatusOK, out)
}

// ServerCreateSymlinkRequest is the body of POST /files/create-symlink.
type ServerCreateSymlinkRequest struct {
	Root   string `json:"root"`
	Path   string `json:"path"`
	Link   string `json:"link" binding:"required"`
	Target string `json:"target" binding:"required"`
}

// postServerCreateSymlink creates a symlink inside the server root.
// @Summary Create symlink
// @Tags Server Files
// @Accept json
// @Param server path string true "Server identifier"
// @Param payload body ServerCreateSymlinkRequest true "Symlink"
// @Success 200 {object} map[string]interface{}
// @Security NodeToken
// @Router /api/servers/{server}/files/create-symlink [post]
func postServerCreateSymlink(c *gin.Context) {
	s := ExtractServer(c)
	var data ServerCreateSymlinkRequest
	if err := c.BindJSON(&data); err != nil {
		return
	}
	root := data.Root
	if root == "" {
		root = data.Path
	}
	if err := s.Filesystem().CreateSymlink(root, data.Link, data.Target); err != nil {
		switch {
		case errors.Is(err, filesystem.ErrSymlinkOutsideRoot):
			abortWithError(c, http.StatusBadRequest, "link and target must be inside the server root")
		case errors.Is(err, filesystem.ErrSymlinkExists):
			abortWithError(c, http.StatusExpectationFailed, "destination already exists")
		case errors.Is(err, filesystem.ErrNotDirectory):
			abortWithError(c, http.StatusExpectationFailed, "path is not a directory")
		default:
			middleware.CaptureAndAbort(c, err)
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{})
}

// ServerPatchSource is where the patch is read from.
type ServerPatchSource struct {
	Type string `json:"type"`
	Data string `json:"data"`
	Path string `json:"path"`
}

// ServerPatchRequest is the body of POST /files/patch.
type ServerPatchRequest struct {
	Root   string            `json:"root"`
	Format string            `json:"format"`
	Source ServerPatchSource `json:"source"`
	File   string            `json:"file"`
	Strip  *int              `json:"strip"`
	User   string            `json:"user"`
}

const (
	patchMaxBytes    = 8 * 1024 * 1024
	patchMaxFileSize = 32 * 1024 * 1024
	patchMaxFiles    = 500
)

// readSmallFile reads a regular file of at most max bytes from the server.
func readSmallFile(fs *filesystem.Filesystem, p string, max int64) ([]byte, error) {
	if err := fs.IsIgnored(p); err != nil {
		return nil, err
	}
	st, err := fs.StatEntry(p)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, filesystem.ErrNotRegularFile
	}
	f, fst, err := fs.File(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if !fst.Mode().IsRegular() {
		return nil, filesystem.ErrNotRegularFile
	}
	if fst.Size() > max {
		return nil, errPatchFileTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errPatchFileTooLarge
	}
	return b, nil
}

var errPatchFileTooLarge = errors.New("file is too large to patch")

type patchResult struct {
	path    string
	before  []byte
	after   []byte
	remove  bool
	created bool
}

// postServerFilesPatch applies a unified (git style) diff to files in the
// server. Every file is checked before anything is written.
// @Summary Patch files
// @Tags Server Files
// @Accept json
// @Produce json
// @Param server path string true "Server identifier"
// @Param payload body ServerPatchRequest true "Patch"
// @Success 200 {object} map[string]interface{}
// @Security NodeToken
// @Router /api/servers/{server}/files/patch [post]
func postServerFilesPatch(c *gin.Context) {
	s := ExtractServer(c)
	var data ServerPatchRequest
	if err := c.BindJSON(&data); err != nil {
		return
	}
	switch strings.ToLower(data.Format) {
	case "", "git", "unified", "diff":
	case "bsdiff":
		abortWithError(c, http.StatusExpectationFailed, "bsdiff patches are not supported by this node")
		return
	default:
		abortWithError(c, http.StatusBadRequest, "unknown patch format")
		return
	}
	strip := 1
	if data.Strip != nil {
		strip = *data.Strip
	}
	root := path.Clean("/" + data.Root)
	fs := s.Filesystem()

	var contents []byte
	switch strings.ToLower(data.Source.Type) {
	case "", "inline":
		if len(data.Source.Data) > patchMaxBytes {
			abortWithError(c, http.StatusRequestEntityTooLarge, "patch is too large")
			return
		}
		contents = []byte(data.Source.Data)
	case "file":
		b, err := readSmallFile(fs, path.Join(root, data.Source.Path), patchMaxBytes)
		if err != nil {
			if errors.Is(err, errPatchFileTooLarge) {
				abortWithError(c, http.StatusRequestEntityTooLarge, "patch is too large")
				return
			}
			if errors.Is(err, filesystem.ErrNotRegularFile) {
				abortWithError(c, http.StatusExpectationFailed, "patch source is not a regular file")
				return
			}
			middleware.CaptureAndAbort(c, err)
			return
		}
		contents = b
	default:
		abortWithError(c, http.StatusBadRequest, "unknown patch source")
		return
	}

	patches, err := filesystem.ParseUnifiedPatch(contents, strip)
	if err != nil {
		abortWithError(c, http.StatusExpectationFailed, err.Error())
		return
	}
	if len(patches) > patchMaxFiles {
		abortWithError(c, http.StatusExpectationFailed, "patch touches too many files")
		return
	}

	seen := make(map[string]bool, len(patches))
	results := make([]patchResult, 0, len(patches))
	for _, p := range patches {
		target := path.Join(root, p.Path())
		if seen[target] {
			abortWithError(c, http.StatusExpectationFailed, "patch changes "+p.Path()+" more than once")
			return
		}
		seen[target] = true
		if err := fs.IsIgnored(target); err != nil {
			middleware.CaptureAndAbort(c, err)
			return
		}
		var before []byte
		if p.IsNew {
			if _, err := fs.StatEntry(target); err == nil {
				abortWithError(c, http.StatusExpectationFailed, p.Path()+" already exists")
				return
			} else if !filesystem.IsErrorCode(err, filesystem.ErrNotExist) {
				middleware.CaptureAndAbort(c, err)
				return
			}
		} else {
			b, err := readSmallFile(fs, target, patchMaxFileSize)
			if err != nil {
				switch {
				case filesystem.IsErrorCode(err, filesystem.ErrNotExist):
					abortWithError(c, http.StatusNotFound, "file not found: "+p.Path())
				case errors.Is(err, errPatchFileTooLarge):
					abortWithError(c, http.StatusExpectationFailed, p.Path()+" is too large to patch")
				case errors.Is(err, filesystem.ErrNotRegularFile):
					abortWithError(c, http.StatusExpectationFailed, p.Path()+" is not a regular file")
				default:
					middleware.CaptureAndAbort(c, err)
				}
				return
			}
			before = b
		}
		after, err := filesystem.ApplyPatchHunks(before, p.Hunks)
		if err != nil {
			abortWithError(c, http.StatusExpectationFailed, p.Path()+": "+err.Error())
			return
		}
		if p.IsDelete && len(after) != 0 {
			abortWithError(c, http.StatusExpectationFailed, p.Path()+": file does not match the deleted contents")
			return
		}
		if len(after) > patchMaxFileSize {
			abortWithError(c, http.StatusExpectationFailed, p.Path()+" would be too large")
			return
		}
		results = append(results, patchResult{path: target, before: before, after: after, remove: p.IsDelete, created: p.IsNew})
	}

	history := s.Diff()
	patched := 0
	for _, r := range results {
		if r.remove {
			if err := fs.Delete(r.path); err != nil {
				middleware.CaptureAndAbort(c, err)
				return
			}
			if history.Enabled() {
				_ = history.ForgetFile(r.path)
			}
			patched++
			continue
		}
		if err := fs.Write(r.path, strings.NewReader(string(r.after)), int64(len(r.after)), 0o644); err != nil {
			middleware.CaptureAndAbort(c, err)
			return
		}
		if history.Enabled() && uint64(len(r.after)) <= history.FileSizeCap() && uint64(len(r.before)) <= history.FileSizeCap() {
			if _, err := history.RecordEdit(strings.TrimPrefix(r.path, "/"), r.before, r.after, data.User); err != nil {
				s.Log().WithError(err).WithField("path", r.path).Warn("failed to record file revision")
			}
		}
		patched++
	}
	c.JSON(http.StatusOK, gin.H{"patched": patched})
}

// ServerSqliteQueryRequest is the body of POST /files/sqlite-query.
type ServerSqliteQueryRequest struct {
	File     string `json:"file" binding:"required"`
	Query    string `json:"query" binding:"required"`
	ReadOnly *bool  `json:"read_only"`
	Rows     int    `json:"rows"`
}

const (
	sqliteQueryMaxLength   = 65535
	sqliteQueryDefaultRows = 100
	sqliteQueryMaxRows     = 1000
	sqliteQueryMaxBytes    = 4 * 1024 * 1024
	sqliteQueryMaxValue    = 256 * 1024
	sqliteQueryDeadline    = 15 * time.Second
)

// sqliteQuerySlots bounds the number of queries running on the node at once.
var sqliteQuerySlots = make(chan struct{}, 2)

// SqliteColumn describes a column of a query result.
type SqliteColumn struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// SqliteResultSet is the result of a query.
type SqliteResultSet struct {
	Columns      []SqliteColumn `json:"columns"`
	Rows         [][]any        `json:"rows"`
	RowsAffected int64          `json:"rows_affected"`
	Truncated    bool           `json:"truncated"`
}

func sqliteValue(v any, budget *int) (any, bool) {
	switch t := v.(type) {
	case nil:
		return nil, true
	case []byte:
		if len(t) > sqliteQueryMaxValue {
			t = t[:sqliteQueryMaxValue]
		}
		*budget -= len(t)
		if utf8.Valid(t) {
			return string(t), *budget >= 0
		}
		return gin.H{"type": "blob", "base64": base64.StdEncoding.EncodeToString(t)}, *budget >= 0
	case string:
		if len(t) > sqliteQueryMaxValue {
			t = t[:sqliteQueryMaxValue]
		}
		*budget -= len(t)
		return t, *budget >= 0
	case time.Time:
		*budget -= 32
		return t.Format(time.RFC3339Nano), *budget >= 0
	default:
		*budget -= 16
		return t, *budget >= 0
	}
}

// postServerFilesSqliteQuery runs a read-only query on an SQLite database in
// the server. The database is opened through the contained file descriptor,
// read-only and immutable, with query_only set.
// @Summary Query SQLite database
// @Tags Server Files
// @Accept json
// @Produce json
// @Param server path string true "Server identifier"
// @Param payload body ServerSqliteQueryRequest true "Query"
// @Success 200 {object} map[string]interface{}
// @Security NodeToken
// @Router /api/servers/{server}/files/sqlite-query [post]
func postServerFilesSqliteQuery(c *gin.Context) {
	s := ExtractServer(c)
	var data ServerSqliteQueryRequest
	if err := c.BindJSON(&data); err != nil {
		return
	}
	if data.ReadOnly != nil && !*data.ReadOnly {
		abortWithError(c, http.StatusBadRequest, "only read-only queries are supported by this node")
		return
	}
	if len(data.Query) == 0 || len(data.Query) > sqliteQueryMaxLength {
		abortWithError(c, http.StatusBadRequest, "query length is invalid")
		return
	}
	rows := data.Rows
	if rows <= 0 {
		rows = sqliteQueryDefaultRows
	}
	if rows > sqliteQueryMaxRows {
		rows = sqliteQueryMaxRows
	}
	fs := s.Filesystem()
	p := path.Clean("/" + data.File)
	if err := fs.IsIgnored(p); err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}
	st, err := fs.StatEntry(p)
	if err != nil {
		if filesystem.IsErrorCode(err, filesystem.ErrNotExist) {
			abortWithError(c, http.StatusNotFound, "file not found")
			return
		}
		middleware.CaptureAndAbort(c, err)
		return
	}
	if st.IsDir() {
		abortWithError(c, http.StatusNotFound, "file not found")
		return
	}
	f, fst, err := fs.File(p)
	if err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}
	defer f.Close()
	if !fst.Mode().IsRegular() {
		abortWithError(c, http.StatusExpectationFailed, "file is not a SQLite database")
		return
	}
	header := make([]byte, 16)
	if _, err := io.ReadFull(f, header); err != nil || string(header) != "SQLite format 3\x00" {
		abortWithError(c, http.StatusExpectationFailed, "file is not a SQLite database")
		return
	}

	var fdPath string
	switch runtime.GOOS {
	case "linux":
		fdPath = fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	case "darwin", "freebsd":
		fdPath = fmt.Sprintf("/dev/fd/%d", f.Fd())
	default:
		abortWithError(c, http.StatusExpectationFailed, "sqlite queries are not supported on this platform")
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), sqliteQueryDeadline)
	defer cancel()
	select {
	case sqliteQuerySlots <- struct{}{}:
		defer func() { <-sqliteQuerySlots }()
	case <-ctx.Done():
		abortWithError(c, http.StatusRequestTimeout, "timed out waiting for a free query slot")
		return
	}

	result, err := runSqliteQuery(ctx, fdPath, data.Query, rows)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			abortWithError(c, http.StatusRequestTimeout, "query took too long")
			return
		}
		abortWithError(c, http.StatusBadRequest, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"results": []*SqliteResultSet{result}})
}

func runSqliteQuery(ctx context.Context, file, query string, maxRows int) (*SqliteResultSet, error) {
	dsn := "file:" + file + "?mode=ro&immutable=1&_pragma=query_only(1)&_pragma=busy_timeout(3000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	rs, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	cols, err := rs.ColumnTypes()
	if err != nil {
		return nil, err
	}
	out := &SqliteResultSet{Columns: make([]SqliteColumn, len(cols)), Rows: [][]any{}}
	for i, col := range cols {
		out.Columns[i] = SqliteColumn{Name: col.Name(), Type: col.DatabaseTypeName()}
	}
	budget := sqliteQueryMaxBytes
	for rs.Next() {
		if len(out.Rows) >= maxRows {
			out.Truncated = true
			break
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rs.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make([]any, len(cols))
		ok := true
		for i, v := range vals {
			var fits bool
			row[i], fits = sqliteValue(v, &budget)
			ok = ok && fits
		}
		if !ok {
			out.Truncated = true
			break
		}
		out.Rows = append(out.Rows, row)
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// serverSelector matches servers by UUID, or every server.
type serverSelector struct {
	all   bool
	uuids map[string]bool
}

func (s *serverSelector) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err == nil {
		if str == "all" || str == "*" {
			s.all = true
			return nil
		}
		return errors.New("servers must be \"all\", a list of UUIDs or a selector object")
	}
	var list []string
	if err := json.Unmarshal(b, &list); err == nil {
		s.uuids = make(map[string]bool, len(list))
		for _, u := range list {
			s.uuids[u] = true
		}
		return nil
	}
	var obj struct {
		Type  string   `json:"type"`
		Uuids []string `json:"uuids"`
	}
	if err := json.Unmarshal(b, &obj); err != nil {
		return err
	}
	switch obj.Type {
	case "all":
		s.all = true
	case "uuids":
		s.uuids = make(map[string]bool, len(obj.Uuids))
		for _, u := range obj.Uuids {
			s.uuids[u] = true
		}
	default:
		return errors.New("unknown server selector type")
	}
	return nil
}

func (s *serverSelector) matches(uuid string) bool {
	return s != nil && (s.all || s.uuids[uuid])
}

// PermissionsInvalidateRequest is the body of POST /api/permissions/invalidate.
type PermissionsInvalidateRequest struct {
	AsOf              int64           `json:"as_of"`
	Users             []string        `json:"users"`
	// Servers accepts "all", "*", an array of UUIDs, or an object with type "all" or "uuids" and a uuids array.
	Servers           *serverSelector `json:"servers" swaggertype:"object"`
	RevokeUsers       []string        `json:"revoke_users"`
	RevokeCredentials []string        `json:"revoke_credentials"`
}

// postPermissionsInvalidate drops permissions the node holds for users, so
// they are taken from a fresh token on the next connection. Users in
// revoke_users lose access to every server until the Panel issues them a new
// token, as with /api/deauthorize-user.
// @Summary Invalidate user permissions
// @Tags System
// @Accept json
// @Produce json
// @Param payload body PermissionsInvalidateRequest true "Users; servers accepts all, *, a UUID array, or a selector object {type: all|uuids, uuids: [...]}"
// @Success 200 {object} map[string]interface{}
// @Security NodeToken
// @Router /api/permissions/invalidate [post]
func postPermissionsInvalidate(c *gin.Context) {
	var data PermissionsInvalidateRequest
	if err := c.BindJSON(&data); err != nil {
		return
	}
	m := middleware.ExtractManager(c)
	for _, s := range m.All() {
		for _, u := range data.RevokeUsers {
			if u == "" {
				continue
			}
			tokens.DenyForServer(s.ID(), u)
			tokens.ClearPushedPermissions(s.ID(), u)
			s.Websockets().CancelUser(u)
			s.Sftp().Cancel(u)
		}
		if data.Servers.matches(s.ID()) {
			tokens.ClearPushedPermissionsForServer(s.ID())
			s.Websockets().CancelAll()
		}
		for _, u := range data.Users {
			if u == "" {
				continue
			}
			tokens.ClearPushedPermissions(s.ID(), u)
			s.Websockets().CancelUser(u)
		}
	}
	c.JSON(http.StatusOK, gin.H{})
}

// ServerWSPermissionsRequest is the body of POST /ws/permissions.
type ServerWSPermissionsRequest struct {
	UserPermissions []struct {
		User         string   `json:"user"`
		Permissions  []string `json:"permissions"`
		IgnoredFiles []string `json:"ignored_files"`
	} `json:"user_permissions"`
}

// postServerWSPermissions updates the permissions of users connected to the
// server's websocket without them reconnecting. Users that lose the
// websocket.connect permission are disconnected. Their SFTP sessions are ended.
// @Summary Push websocket permissions
// @Tags Servers
// @Accept json
// @Produce json
// @Param server path string true "Server identifier"
// @Param payload body ServerWSPermissionsRequest true "Permissions"
// @Success 200 {object} map[string]interface{}
// @Security NodeToken
// @Router /api/servers/{server}/ws/permissions [post]
func postServerWSPermissions(c *gin.Context) {
	s := ExtractServer(c)
	var data ServerWSPermissionsRequest
	if err := c.BindJSON(&data); err != nil {
		return
	}
	for _, up := range data.UserPermissions {
		if up.User == "" {
			abortWithError(c, http.StatusBadRequest, "user is required")
			return
		}
	}
	for _, up := range data.UserPermissions {
		tokens.SetPushedPermissions(s.ID(), up.User, up.Permissions, up.IgnoredFiles)
		if !tokens.PermissionsAllow(up.Permissions, "websocket.connect") {
			s.Websockets().CancelUser(up.User)
		}
		// SFTP and SSH console sessions keep the permissions from their login,
		// so they have to authenticate with the Panel again.
		s.Sftp().Cancel(up.User)
	}
	c.JSON(http.StatusOK, gin.H{})
}
