package middleware

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/apex/log"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type captureHandler struct {
	mu      sync.Mutex
	entries []*log.Entry
}

func (h *captureHandler) HandleLog(e *log.Entry) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	fields := log.Fields{}
	for k, v := range e.Fields {
		fields[k] = v
	}
	h.entries = append(h.entries, &log.Entry{
		Level:   e.Level,
		Message: e.Message,
		Fields:  fields,
	})
	return nil
}

func TestAbortLogsPathWithoutQuery(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &captureHandler{}
	prev := log.Log
	log.Log = &log.Logger{Handler: h, Level: log.DebugLevel}
	t.Cleanup(func() { log.Log = prev })

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/servers/abc/files?token=secret-value", nil)

	NewError(errors.New("boom")).Abort(c, http.StatusInternalServerError)

	require.NotEmpty(t, h.entries)
	url, ok := h.entries[0].Fields["url"].(string)
	require.True(t, ok)
	require.Equal(t, "/api/servers/abc/files", url)
	require.NotContains(t, url, "token")
	require.NotContains(t, url, "secret-value")
}
