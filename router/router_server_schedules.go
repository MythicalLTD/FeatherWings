package router

import (
	"net/http"

	"emperror.dev/errors"
	"github.com/gin-gonic/gin"

	"github.com/mythicalltd/featherwings/router/middleware"
	"github.com/mythicalltd/featherwings/server/schedules"
)

type serverSchedulesSwaggerRequest struct { Schedules []map[string]interface{} `json:"schedules"` }

type serverSchedulesRequest struct {
	Schedules []schedules.Schedule `json:"schedules"`
}

type serverScheduleTriggerRequest struct {
	// Force starts the run even when the online requirement or the
	// conditions of the schedule are not met.
	Force bool `json:"force"`
}

func scheduleError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, schedules.ErrNotFound):
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "The requested schedule was not found."})
	case errors.Is(err, schedules.ErrAlreadyRunning):
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "The schedule is already running."})
	case errors.Is(err, schedules.ErrNotRunning):
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "The schedule is not running."})
	case errors.Is(err, schedules.ErrStopped):
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "Schedules are stopped for this server."})
	case errors.Is(err, schedules.ErrSkipped):
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, schedules.ErrTooMany):
		c.AbortWithStatusJSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
	default:
		middleware.CaptureAndAbort(c, err)
	}
}

// getServerSchedules returns the daemon schedules of a server with their
// runtime state and recent runs.
// @Summary List daemon schedules
// @Tags Server Schedules
// @Produce json
// @Security NodeToken
// @Param server path string true "Server identifier"
// @Success 200 {object} map[string]any
// @Router /api/servers/{server}/schedules [get]
func getServerSchedules(c *gin.Context) {
	s := ExtractServer(c)
	c.JSON(http.StatusOK, gin.H{"schedules": s.Schedules().List()})
}

func applyServerSchedules(c *gin.Context, replace bool) {
	s := ExtractServer(c)
	var data serverSchedulesRequest
	if err := c.BindJSON(&data); err != nil {
		return
	}
	var (
		list []schedules.Status
		err  error
	)
	if replace {
		list, err = s.Schedules().Replace(data.Schedules)
	} else {
		list, err = s.Schedules().Sync(data.Schedules)
	}
	if err != nil {
		if errors.Is(err, schedules.ErrStopped) || errors.Is(err, schedules.ErrTooMany) {
			scheduleError(c, err)
			return
		}
		c.AbortWithStatusJSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"schedules": list})
}

// putServerSchedules replaces every daemon schedule of a server.
// @Summary Replace daemon schedules
// @Tags Server Schedules
// @Accept json
// @Produce json
// @Param server path string true "Server identifier"
// @Param data body serverSchedulesSwaggerRequest true "Schedule definitions"
// @Success 200 {object} map[string]any
// @Failure 422 {object} ErrorResponse
// @Router /api/servers/{server}/schedules [put]
// @Security NodeToken
func putServerSchedules(c *gin.Context) { applyServerSchedules(c, true) }

// postServerSchedulesSync adds or updates daemon schedules of a server and
// leaves the others in place.
// @Summary Sync daemon schedules
// @Tags Server Schedules
// @Accept json
// @Produce json
// @Param server path string true "Server identifier"
// @Param data body serverSchedulesSwaggerRequest true "Schedule definitions"
// @Success 200 {object} map[string]any
// @Failure 422 {object} ErrorResponse
// @Router /api/servers/{server}/schedules/sync [post]
// @Security NodeToken
func postServerSchedulesSync(c *gin.Context) { applyServerSchedules(c, false) }

// postServerScheduleTrigger starts a run of a schedule.
// @Summary Run a daemon schedule now
// @Tags Server Schedules
// @Accept json
// @Produce json
// @Param server path string true "Server identifier"
// @Param data body serverScheduleTriggerRequest false "Optional trigger options; force bypasses online and schedule conditions"
// @Param schedule path string true "Schedule UUID"
// @Success 202 {object} map[string]any
// @Failure 404 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse
// @Router /api/servers/{server}/schedules/{schedule}/trigger [post]
// @Security NodeToken
func postServerScheduleTrigger(c *gin.Context) {
	s := ExtractServer(c)
	var data serverScheduleTriggerRequest
	if c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&data); err != nil {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "The request body is not valid JSON."})
			return
		}
	}
	id, err := s.Schedules().Trigger(c.Param("schedule"), "manual", data.Force)
	if err != nil {
		scheduleError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"run_id": id})
}

// postServerScheduleAbort cancels the current run of a schedule.
// @Summary Abort a daemon schedule run
// @Tags Server Schedules
// @Param server path string true "Server identifier"
// @Param schedule path string true "Schedule UUID"
// @Success 202 "Accepted"
// @Failure 404 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse
// @Router /api/servers/{server}/schedules/{schedule}/abort [post]
// @Security NodeToken
func postServerScheduleAbort(c *gin.Context) {
	s := ExtractServer(c)
	if err := s.Schedules().Abort(c.Param("schedule")); err != nil {
		scheduleError(c, err)
		return
	}
	c.Status(http.StatusAccepted)
}

// deleteServerSchedule removes a schedule, aborting it when it runs.
// @Summary Delete a daemon schedule
// @Tags Server Schedules
// @Param server path string true "Server identifier"
// @Param schedule path string true "Schedule UUID"
// @Success 204 "No Content"
// @Failure 404 {object} ErrorResponse
// @Router /api/servers/{server}/schedules/{schedule} [delete]
// @Security NodeToken
func deleteServerSchedule(c *gin.Context) {
	s := ExtractServer(c)
	if err := s.Schedules().Delete(c.Param("schedule")); err != nil {
		scheduleError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
