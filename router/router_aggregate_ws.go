package router

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/router/middleware"
	"github.com/mythicalltd/featherwings/server"
	"github.com/mythicalltd/featherwings/system"
)

const (
	aggregateWSWriteTimeout = 10 * time.Second
	aggregateWSPingInterval = 30 * time.Second
	aggregateWSPongTimeout  = 75 * time.Second
	systemLogTailMaxLines   = 10_000
	systemLogTailMaxScan    = 16 * 1024 * 1024
	systemLogMaxLine        = 64 * 1024
	systemLogPollInterval   = 500 * time.Millisecond
)

// aggregateWSUpgrader upgrades connections to the node level websockets. They
// are authorized with the node token in the Authorization header, which a
// browser cannot send, so the origin is not checked.
var aggregateWSUpgrader = websocket.Upgrader{
	CheckOrigin: func(*http.Request) bool { return true },
}

// aggregateConn wraps a node level websocket connection. Its context is
// canceled when the client disconnects, so producers stop right away.
type aggregateConn struct {
	conn   *websocket.Conn
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
}

func upgradeAggregateWS(c *gin.Context) (*aggregateConn, bool) {
	middleware.ClearDeadlines(c)
	conn, err := aggregateWSUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		// The upgrader has already written an error response.
		c.Abort()
		return nil, false
	}
	conn.SetReadLimit(4096)
	ctx, cancel := context.WithCancel(context.Background())
	a := &aggregateConn{conn: conn, ctx: ctx, cancel: cancel}
	_ = conn.SetReadDeadline(time.Now().Add(aggregateWSPongTimeout))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(aggregateWSPongTimeout))
	})
	// Read until the client goes away; nothing it sends is used.
	go func() {
		defer cancel()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(aggregateWSPongTimeout))
		}
	}()
	// Keep the connection alive and notice dead peers.
	go func() {
		t := time.NewTicker(aggregateWSPingInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.mu.Lock()
				err := conn.WriteControl(websocket.PingMessage, []byte{1, 2, 3}, time.Now().Add(aggregateWSWriteTimeout))
				a.mu.Unlock()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()
	return a, true
}

func (a *aggregateConn) send(b []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.conn.SetWriteDeadline(time.Now().Add(aggregateWSWriteTimeout))
	if err := a.conn.WriteMessage(websocket.TextMessage, b); err != nil {
		a.cancel()
		return err
	}
	return nil
}

func (a *aggregateConn) close() {
	a.cancel()
	a.mu.Lock()
	_ = a.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
	a.mu.Unlock()
	_ = a.conn.Close()
}

// streamInterval sends the value produced every interval until the client
// disconnects.
func (a *aggregateConn) streamInterval(interval time.Duration, produce func() (any, error)) {
	defer a.close()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		v, err := produce()
		if err == nil {
			b, err := json.Marshal(v)
			if err == nil {
				if a.send(b) != nil {
					return
				}
			}
		}
		select {
		case <-a.ctx.Done():
			return
		case <-t.C:
		}
	}
}

func wsInterval(c *gin.Context) time.Duration {
	if v, err := strconv.Atoi(c.Query("interval")); err == nil && v >= 1 && v <= 60 {
		return time.Duration(v) * time.Second
	}
	return time.Second
}

// getServersUtilizationWS streams the resource usage of every server on the
// node, keyed by server UUID.
// @Summary Stream server utilization
// @Tags Servers
// @Param interval query int false "Seconds between updates (1-60)"
// @Success 101 {string} string "Switching Protocols"
// @Security NodeToken
// @Router /api/servers/utilization/ws [get]
func getServersUtilizationWS(c *gin.Context) {
	m := middleware.ExtractManager(c)
	interval := wsInterval(c)
	a, ok := upgradeAggregateWS(c)
	if !ok {
		return
	}
	a.streamInterval(interval, func() (any, error) {
		out := make(map[string]server.ResourceUsage)
		for _, s := range m.All() {
			out[s.ID()] = s.Proc()
		}
		return out, nil
	})
}

// getSystemStatsWS streams the node's utilization.
// @Summary Stream system utilization
// @Tags System
// @Param interval query int false "Seconds between updates (1-60)"
// @Success 101 {string} string "Switching Protocols"
// @Security NodeToken
// @Router /api/system/stats/ws [get]
func getSystemStatsWS(c *gin.Context) {
	interval := wsInterval(c)
	a, ok := upgradeAggregateWS(c)
	if !ok {
		return
	}
	a.streamInterval(interval, func() (any, error) {
		cfg := config.Get()
		return system.GetSystemUtilization(
			cfg.System.RootDirectory,
			cfg.System.LogDirectory,
			cfg.System.Data,
			cfg.System.ArchiveDirectory,
			cfg.System.BackupDirectory,
			cfg.System.TmpDirectory,
		)
	})
}

// SystemLogFile describes a file in the node's log directory.
type SystemLogFile struct {
	Name            string    `json:"name"`
	CompressionType string    `json:"compression_type"`
	Size            int64     `json:"size"`
	LastModified    time.Time `json:"last_modified"`
}

func logCompressionType(name string) string {
	if strings.HasSuffix(strings.ToLower(name), ".gz") {
		return "gz"
	}
	return "none"
}

// getSystemLogs lists the files in the node's log directory.
// @Summary List system log files
// @Tags System
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Security NodeToken
// @Router /api/system/logs [get]
func getSystemLogs(c *gin.Context) {
	dir := config.Get().System.LogDirectory
	entries, err := os.ReadDir(dir)
	if err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}
	files := make([]SystemLogFile, 0, len(entries))
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, SystemLogFile{
			Name:            e.Name(),
			CompressionType: logCompressionType(e.Name()),
			Size:            info.Size(),
			LastModified:    info.ModTime().UTC(),
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].LastModified.Before(files[j].LastModified) })
	c.JSON(http.StatusOK, gin.H{"log_files": files})
}

// systemLogPath returns the path of a file directly inside the log directory,
// or false if name is not such a regular file.
func systemLogPath(name string) (string, bool) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") || filepath.Base(name) != name {
		return "", false
	}
	p := filepath.Join(config.Get().System.LogDirectory, name)
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	return p, true
}

// lineSplitter turns chunks of bytes into lines, splitting overly long lines.
type lineSplitter struct {
	buf []byte
}

func (l *lineSplitter) push(b []byte, emit func([]byte) error) error {
	l.buf = append(l.buf, b...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			if len(l.buf) >= systemLogMaxLine {
				if err := emit(l.buf[:systemLogMaxLine]); err != nil {
					return err
				}
				l.buf = append(l.buf[:0], l.buf[systemLogMaxLine:]...)
				continue
			}
			return nil
		}
		line := bytes.TrimSuffix(l.buf[:i], []byte{'\r'})
		if err := emit(line); err != nil {
			return err
		}
		l.buf = append(l.buf[:0], l.buf[i+1:]...)
	}
}

func (l *lineSplitter) flush(emit func([]byte) error) error {
	if len(l.buf) == 0 {
		return nil
	}
	err := emit(l.buf)
	l.buf = l.buf[:0]
	return err
}

// tailOffset returns the offset at which the last n lines of f start, looking
// at most systemLogTailMaxScan bytes back from size.
func tailOffset(f io.ReaderAt, size int64, n int) int64 {
	if n <= 0 {
		return size
	}
	const chunk = 64 * 1024
	end := size
	// A trailing newline ends the last line rather than starting a new one.
	if end > 0 {
		b := make([]byte, 1)
		if _, err := f.ReadAt(b, end-1); err == nil && b[0] == '\n' {
			end--
		}
	}
	found := 0
	pos := end
	buf := make([]byte, chunk)
	for pos > 0 && size-pos < systemLogTailMaxScan {
		read := int64(chunk)
		if pos < read {
			read = pos
		}
		pos -= read
		if _, err := f.ReadAt(buf[:read], pos); err != nil && err != io.EOF {
			return pos
		}
		for i := read - 1; i >= 0; i-- {
			if buf[i] == '\n' {
				found++
				if found == n {
					return pos + i + 1
				}
			}
		}
	}
	return pos
}

// getSystemLogWS streams a log file from the node's log directory, starting
// with its last lines lines (or the whole file) and following new output.
// Compressed files are sent once and the connection is closed.
// @Summary Stream system log file
// @Tags System
// @Param file path string true "Log file name"
// @Param lines query int false "Number of trailing lines to start with"
// @Success 101 {string} string "Switching Protocols"
// @Failure 404 {object} ErrorResponse
// @Security NodeToken
// @Router /api/system/logs/{file}/ws [get]
func getSystemLogWS(c *gin.Context) {
	p, ok := systemLogPath(c.Param("file"))
	if !ok {
		abortWithError(c, http.StatusNotFound, "log file not found")
		return
	}
	lines := -1
	if v := c.Query("lines"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			abortWithError(c, http.StatusBadRequest, "invalid lines")
			return
		}
		if n > systemLogTailMaxLines {
			n = systemLogTailMaxLines
		}
		lines = n
	}
	f, err := os.Open(p)
	if err != nil {
		abortWithError(c, http.StatusNotFound, "log file not found")
		return
	}
	defer f.Close()

	a, ok := upgradeAggregateWS(c)
	if !ok {
		return
	}
	defer a.close()
	emit := func(b []byte) error { return a.send(b) }
	var splitter lineSplitter

	if logCompressionType(p) == "gz" {
		zr, err := gzip.NewReader(bufio.NewReader(f))
		if err != nil {
			return
		}
		defer zr.Close()
		var ring [][]byte
		buf := make([]byte, 32*1024)
		collect := emit
		if lines >= 0 {
			collect = func(b []byte) error {
				ring = append(ring, append([]byte(nil), b...))
				if len(ring) > lines {
					ring = ring[1:]
				}
				return nil
			}
		}
		for a.ctx.Err() == nil {
			n, err := zr.Read(buf)
			if n > 0 {
				if splitter.push(buf[:n], collect) != nil {
					return
				}
			}
			if err != nil {
				break
			}
		}
		_ = splitter.flush(collect)
		for _, l := range ring {
			if emit(l) != nil {
				return
			}
		}
		return
	}

	var pos int64
	if lines >= 0 {
		if st, err := f.Stat(); err == nil {
			pos = tailOffset(f, st.Size(), lines)
		}
	}
	buf := make([]byte, 64*1024)
	t := time.NewTicker(systemLogPollInterval)
	defer t.Stop()
	for {
		st, err := f.Stat()
		if err != nil {
			return
		}
		if st.Size() < pos {
			// The file was truncated or rotated in place.
			pos = 0
			splitter = lineSplitter{}
		}
		for pos < st.Size() {
			n, err := f.ReadAt(buf, pos)
			if n > 0 {
				pos += int64(n)
				if splitter.push(buf[:n], emit) != nil {
					return
				}
			}
			if err != nil {
				break
			}
		}
		select {
		case <-a.ctx.Done():
			return
		case <-t.C:
		}
	}
}
