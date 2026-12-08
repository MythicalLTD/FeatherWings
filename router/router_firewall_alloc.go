package router

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/mythicalltd/featherwings/firewall/allocfw"
)

// getAllocationFirewall returns the state of the firewall rules derived from
// server allocations.
// @Summary Allocation firewall status
// @Description Shows the configured and detected backend, firewall managers found on the host, and for IPv4 and IPv6 whether the FEATHER-ALLOC chain and its jump from DOCKER-USER exist and match the allocations of the servers on this node. Inspecting the rules never changes them.
// @Tags Firewall
// @Produce json
// @Success 200 {object} allocfw.Status
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/firewall/allocations [get]
func getAllocationFirewall(c *gin.Context) {
	r := allocfw.Default()
	if r == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, ErrorResponse{Error: "allocation firewall is not initialized yet"})
		return
	}
	c.JSON(http.StatusOK, r.Status(c.Request.Context()))
}

// postAllocationFirewallReconcile brings the rules in line with the allocations.
// @Summary Reconcile allocation firewall
// @Description Rewrites the FEATHER-ALLOC chains and their jump from DOCKER-USER so they match the allocations of the servers on this node, or removes them when the feature is off. With dry_run=1 nothing is changed and the planned changes are returned.
// @Tags Firewall
// @Produce json
// @Param dry_run query bool false "Only report the changes"
// @Success 200 {object} allocfw.Plan
// @Failure 500 {object} allocfw.Plan
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/firewall/allocations/reconcile [post]
func postAllocationFirewallReconcile(c *gin.Context) {
	r := allocfw.Default()
	if r == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, ErrorResponse{Error: "allocation firewall is not initialized yet"})
		return
	}
	plan, err := r.Reconcile(c.Request.Context(), isTruthyQuery(c.Query("dry_run")))
	if err != nil {
		c.JSON(http.StatusInternalServerError, plan)
		return
	}
	c.JSON(http.StatusOK, plan)
}
