package middleware

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/gin-gonic/gin"

	"github.com/mythicalltd/featherwings/internal/ufs"
	"github.com/mythicalltd/featherwings/server"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

// RequestError is a custom error type returned when something goes wrong with
// any of the HTTP endpoints.
type RequestError struct {
	err    error
	status int
	msg    string
}

// NewError returns a new RequestError for the provided error.
func NewError(err error) *RequestError {
	return &RequestError{
		// Attach a stacktrace to the error if it is missing at this point and mark it
		// as originating from the location where NewError was called, rather than this
		// specific point in the code.
		err: errors.WithStackDepthIf(err, 1),
	}
}

// SetMessage allows for a custom error message to be set on an existing
// RequestError instance.
func (re *RequestError) SetMessage(m string) {
	re.msg = m
}

// SetStatus sets the HTTP status code for the error response. By default this
// is a HTTP-500 error.
func (re *RequestError) SetStatus(s int) {
	re.status = s
}

// Abort aborts the given HTTP request with the specified status code and then
// logs the event into the logs. The error that is output will include the unique
// request ID if it is present.
func (re *RequestError) Abort(c *gin.Context, status int) {
	reqId := c.Writer.Header().Get("X-Request-Id")

	// Generate the base logger instance, attaching the unique request ID and
	// the path that was requested (without the query string).
	event := log.WithField("request_id", reqId).WithField("url", c.Request.URL.Path)
	// If there is a server present in the gin.Context stack go ahead and pull it
	// and attach that server UUID to the logs as well so that we can see what specific
	// server triggered this error.
	if s, ok := c.Get("server"); ok {
		if s, ok := s.(*server.Server); ok {
			event = event.WithField("server_id", s.ID())
		}
	}

	if c.Writer.Status() == 200 {
		// Handle context deadlines being exceeded a little differently since we want
		// to report a more user-friendly error and a proper error code. The "context
		// canceled" error is generally when a request is terminated before all of the
		// logic is finished running.
		if errors.Is(re.err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
			re.SetStatus(status)
			re.SetMessage("The server could not process this request in time, please try again.")
		} else if strings.Contains(re.Cause().Error(), "context canceled") {
			status = http.StatusBadRequest
			re.SetStatus(status)
			re.SetMessage("Request aborted by client.")
		}
	}

	// c.Writer.Status() will be a non-200 value if the headers have already been sent
	// to the requester but an error is encountered. This can happen if there is an issue
	// marshaling a struct placed into a c.JSON() call (or c.AbortWithJSON() call).
	if status >= 500 || c.Writer.Status() != 200 {
		event.WithField("status", status).WithField("error", re.err).Error("error while handling HTTP request")
	} else {
		event.WithField("status", status).WithField("error", re.err).Debug("error handling HTTP request (not a server error)")
	}
	if re.msg == "" {
		re.msg = "An unexpected error was encountered while processing this request"
	}
	// Now abort the request with the error message and include the unique request
	// ID that was present to make things super easy on people who don't know how
	// or cannot view the response headers (where X-Request-Id would be present).
	c.AbortWithStatusJSON(status, gin.H{"error": re.msg, "request_id": reqId})
}

// Cause returns the underlying error.
func (re *RequestError) Cause() error {
	return re.err
}

// Error returns the underlying error message for this request.
func (re *RequestError) Error() string {
	return re.err.Error()
}

// Looks at the given RequestError and determines if it is a specific filesystem
// error that we can process and return differently for the user.
//
// Some external things end up calling fmt.Errorf() on our filesystem errors
// which ends up just unleashing chaos on the system. For the sake of this,
// fallback to using text checks.
//
// If the error passed into this call is nil or does not match empty values will
// be returned to the caller.
func (re *RequestError) asFilesystemError() (int, string) {
	err := re.Cause()
	if err == nil {
		return 0, ""
	}
	if filesystem.IsErrorCode(err, filesystem.ErrNotExist) ||
		filesystem.IsErrorCode(err, filesystem.ErrCodePathResolution) || strings.Contains(err.Error(), "file does not exist") ||
		strings.Contains(err.Error(), "resolves to a location outside the server root") {
		return http.StatusNotFound, "The requested resources was not found on the system."
	}
	if filesystem.IsErrorCode(err, filesystem.ErrCodeDenylistFile) || strings.Contains(err.Error(), "filesystem: file access prohibited") {
		return http.StatusForbidden, "This file cannot be modified: present in egg denylist."
	}
	if filesystem.IsErrorCode(err, filesystem.ErrCodeIsDirectory) || strings.Contains(err.Error(), "filesystem: is a directory") {
		return http.StatusBadRequest, "Cannot perform that action: file is a directory."
	}
	if errors.Is(err, ufs.ErrNotRegular) {
		return http.StatusBadRequest, "Cannot perform that action: not a regular file."
	}
	if filesystem.IsErrorCode(err, filesystem.ErrCodeDiskSpace) || strings.Contains(err.Error(), "filesystem: not enough disk space") {
		return http.StatusBadRequest, "There is not enough disk space available to perform that action."
	}
	if strings.HasSuffix(err.Error(), "file name too long") {
		return http.StatusBadRequest, "Cannot perform that action: file name is too long."
	}
	if filesystem.IsErrorCode(err, filesystem.ErrCodeTrashItemTooLarge) {
		var fserr *filesystem.Error
		if errors.As(err, &fserr) && fserr.ItemName() != "" {
			return http.StatusBadRequest, fmt.Sprintf("%s is larger than the trash size limit. Permanently delete it instead, or ask an admin to raise the limit.", fserr.ItemName())
		}
		return http.StatusBadRequest, "This item is larger than the trash size limit. Permanently delete it instead, or ask an admin to raise the limit."
	}
	if filesystem.IsErrorCode(err, filesystem.ErrCodeTrashEntryNotFound) ||
		strings.Contains(err.Error(), "trash entry") && strings.Contains(err.Error(), "was not found") {
		return http.StatusNotFound, "That item is no longer in the trash. Refresh the page and try again."
	}
	if filesystem.IsErrorCode(err, filesystem.ErrCodeTrashRestoreConflict) {
		var fserr *filesystem.Error
		if errors.As(err, &fserr) {
			if name := fserr.ConflictName(); name != "" {
				return http.StatusConflict, fmt.Sprintf("Cannot restore %s: a file or folder already exists at the original location.", name)
			}
		}
		return http.StatusConflict, "Cannot restore: a file or folder already exists at the original location."
	}
	if e, ok := err.(*os.SyscallError); ok && e.Syscall == "readdirent" {
		return http.StatusNotFound, "The requested directory does not exist."
	}
	return 0, ""
}

// asDownloaderError maps remote file pull (downloader) failures to clear client
// messages so panel/MCP/AI clients can act on them instead of a generic 500.
func (re *RequestError) asDownloaderError() (int, string) {
	err := re.Cause()
	if err == nil {
		return 0, ""
	}
	msg := err.Error()

	switch {
	case strings.Contains(msg, "downloader: got bad response status from endpoint:"):
		status := strings.TrimSpace(msg[strings.Index(msg, "endpoint:")+len("endpoint:"):])
		return http.StatusBadGateway, "Remote URL returned an error status: " + status + ". Check the URL is a direct download link."
	case strings.Contains(msg, "downloader: remote URL returned an HTML page"):
		return http.StatusBadRequest, "Remote URL returned an HTML page instead of a file. Use a direct download link (not a browser download page)."
	case strings.Contains(msg, "downloader: request is missing ContentLength"):
		return http.StatusBadRequest, "Remote URL did not send Content-Length. Use a direct file URL, or the host blocked automated downloads."
	case strings.Contains(msg, "downloader: failed to perform request"):
		cause := strings.TrimSpace(msg)
		switch {
		case strings.Contains(msg, "no such host") || strings.Contains(msg, "Name or service not known") || strings.Contains(msg, "lookup "):
			return http.StatusBadGateway, "DNS lookup failed for the remote hostname (no such host). The URL host is dead or unreachable from this Wings node — try a different direct CDN URL. Detail: " + cause
		case strings.Contains(msg, "timeout") || strings.Contains(msg, "Timeout") || strings.Contains(msg, "i/o timeout"):
			return http.StatusBadGateway, "Timed out reaching the remote URL from this Wings node. Try another mirror/CDN. Detail: " + cause
		case strings.Contains(msg, "tls:") || strings.Contains(msg, "x509:") || strings.Contains(msg, "certificate"):
			return http.StatusBadGateway, "TLS/certificate failure reaching the remote URL. Use a valid public HTTPS URL. Detail: " + cause
		case strings.Contains(msg, "connection refused"):
			return http.StatusBadGateway, "Remote host refused the connection. Try another URL. Detail: " + cause
		default:
			return http.StatusBadGateway, "Could not reach the remote URL (network/DNS/TLS failure). This usually means a bad/dead download host, not a Wings outage. Detail: " + cause
		}
	case strings.Contains(msg, "downloader: detected redirect loop"):
		return http.StatusBadRequest, "Remote URL redirect loop detected. Use a final direct download URL."
	case strings.Contains(msg, "downloader: exceeded maximum redirect attempts"):
		return http.StatusBadRequest, "Remote URL redirected too many times. Use a final direct download URL."
	case strings.Contains(msg, "downloader: redirect to unsupported scheme"):
		return http.StatusBadRequest, "Remote URL redirected to an unsupported scheme."
	case strings.Contains(msg, "downloader: redirect response missing location"):
		return http.StatusBadGateway, "Remote URL returned a redirect without a Location header."
	case strings.Contains(msg, "downloader: invalid redirect location"):
		return http.StatusBadGateway, "Remote URL returned an invalid redirect Location."
	case strings.Contains(msg, "downloader: failed to create request"):
		return http.StatusBadRequest, "Invalid remote URL for download."
	case strings.Contains(msg, "downloader: download request url is nil"):
		return http.StatusBadRequest, "Missing remote URL for download."
	case strings.Contains(msg, "downloader: invalid \"Content-Disposition\""):
		return http.StatusBadGateway, "Remote URL sent an invalid Content-Disposition header. Pass fileName explicitly."
	case strings.Contains(msg, "downloader: failed to write file"):
		// Prefer filesystem mapping when present; otherwise give a clear write failure.
		if status, fsMsg := re.asFilesystemError(); fsMsg != "" {
			return status, fsMsg
		}
		return http.StatusBadRequest, "Failed to write the downloaded file to the server directory: " + msg
	case strings.Contains(msg, "destination resolves to internal network location") || strings.Contains(msg, "ErrInternalResolution"):
		return http.StatusForbidden, "That URL points to a blocked/internal address and cannot be pulled from this node."
	}

	if strings.HasPrefix(msg, "downloader:") {
		return http.StatusBadRequest, "Remote file pull failed: " + strings.TrimPrefix(msg, "downloader: ")
	}

	return 0, ""
}

// asDockerError maps common Docker daemon failures to clear API messages.
func (re *RequestError) asDockerError() (int, string) {
	err := re.Cause()
	if err == nil {
		return 0, ""
	}
	msg := err.Error()

	switch {
	case strings.Contains(msg, "No such container"):
		return http.StatusConflict, "Docker container is not running (it may have crashed or not started yet). Check console/install logs for why it exited."
	case strings.Contains(msg, "is not running"):
		return http.StatusConflict, "Docker container is not running."
	case strings.Contains(msg, "No such image"):
		return http.StatusBadRequest, "Required Docker image is missing. Try starting the server again so Wings can pull it."
	}

	return 0, ""
}
