package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

// The status of the response is the one chosen for a deadline or a cancelled
// request, not the one the caller passed in.
func TestAbortAnswersWithStatusForTimeoutAndCancel(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"deadline": {context.DeadlineExceeded, http.StatusGatewayTimeout},
		"canceled": {context.Canceled, http.StatusBadRequest},
		"other":    {errors.New("boom"), http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodGet, "/", nil)

			NewError(tc.err).Abort(c, http.StatusInternalServerError)

			require.Equal(t, tc.status, w.Code)
		})
	}
}
