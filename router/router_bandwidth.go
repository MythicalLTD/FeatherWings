package router

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/mythicalltd/featherwings/internal/bandwidth"
	"github.com/mythicalltd/featherwings/router/middleware"
	"github.com/mythicalltd/featherwings/server"
)

const (
	bandwidthDefaultDays = 30
	bandwidthMaxDays     = 100
)

// ServerBandwidthResponse is the daily traffic and limit state of one server.
type ServerBandwidthResponse struct {
	Server   string                 `json:"server"`
	Timezone string                 `json:"timezone"`
	From     string                 `json:"from"`
	Days     []bandwidth.Day        `json:"days"`
	Status   server.BandwidthStatus `json:"status"`
}

// SystemBandwidthResponse is the daily traffic of every server on the node.
type SystemBandwidthResponse struct {
	Timezone string                     `json:"timezone"`
	From     string                     `json:"from"`
	Servers  map[string][]bandwidth.Day `json:"servers"`
}

// bandwidthFrom reads the days query value and returns the first day of the window.
func bandwidthFrom(c *gin.Context) time.Time {
	days := bandwidthDefaultDays
	if v, err := strconv.Atoi(c.Query("days")); err == nil {
		days = v
	}
	if days < 1 {
		days = 1
	}
	if days > bandwidthMaxDays {
		days = bandwidthMaxDays
	}
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	return today.AddDate(0, 0, -(days - 1))
}

// getServerBandwidth returns a server's traffic per UTC day and its quota and speed limit state.
// @Summary Get server bandwidth usage
// @Description Network traffic per UTC day (bytes received and sent by the server), the traffic of the current quota period and the speed limit in place.
// @Tags Servers
// @Produce json
// @Param server path string true "Server UUID"
// @Param days query int false "Number of days, 1 to 100 (default 30)"
// @Success 200 {object} ServerBandwidthResponse
// @Failure 404 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/bandwidth [get]
func getServerBandwidth(c *gin.Context) {
	s := ExtractServer(c)
	from := bandwidthFrom(c)
	days, err := bandwidth.Default().Daily(s.ID(), from)
	if err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}
	status, err := s.BandwidthStatus()
	if err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}
	if days == nil {
		days = []bandwidth.Day{}
	}
	c.JSON(http.StatusOK, ServerBandwidthResponse{
		Server:   s.ID(),
		Timezone: "UTC",
		From:     from.Format(bandwidth.DayFormat),
		Days:     days,
		Status:   status,
	})
}

// getSystemBandwidth returns the traffic per UTC day of every server on the node.
// @Summary Get node bandwidth usage
// @Description Network traffic per UTC day for every server on this node that had any, keyed by server UUID. The panel reads this to keep its daily statistics.
// @Tags System
// @Produce json
// @Param days query int false "Number of days, 1 to 100 (default 30)"
// @Success 200 {object} SystemBandwidthResponse
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/system/bandwidth [get]
func getSystemBandwidth(c *gin.Context) {
	from := bandwidthFrom(c)
	all, err := bandwidth.Default().AllDaily(from)
	if err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}
	c.JSON(http.StatusOK, SystemBandwidthResponse{
		Timezone: "UTC",
		From:     from.Format(bandwidth.DayFormat),
		Servers:  all,
	})
}
