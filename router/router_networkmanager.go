package router

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/mythicalltd/featherwings/firewall/allocfw"
	"github.com/mythicalltd/featherwings/networkmanager"
)

type networkManagerAllocationFirewallPlan = allocfw.Plan

// getNetworkManagerStatus returns a read-only host inventory and protected listener registry.
// @Summary Network Manager status
// @Description Returns detected network interfaces, available networking tools, and protected FeatherWings infrastructure listeners. The endpoint does not change host networking.
// @Tags Network
// @Produce json
// @Success 200 {object} networkmanager.Status
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/status [get]
func getNetworkManagerStatus(c *gin.Context) {
	manager := networkmanager.Default()
	if manager == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, ErrorResponse{Error: "network manager is not initialized"})
		return
	}
	status, err := manager.Status(c.Request.Context())
	if err != nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, ErrorResponse{Error: err.Error()})
		return
	}
	c.JSON(http.StatusOK, status)
}

// postNetworkManagerReconcile runs the allocation firewall through the Network Manager.
// @Summary Reconcile node allocation firewall
// @Description Applies the allocation firewall plan through the existing FeatherWings reconciler. With dry_run=1 it only reports the proposed changes.
// @Tags Network
// @Produce json
// @Param dry_run query bool false "Only report the changes"
// @Success 200 {object} networkManagerAllocationFirewallPlan
// @Failure 500 {object} networkManagerAllocationFirewallPlan
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/reconcile [post]
func postNetworkManagerReconcile(c *gin.Context) {
	manager := networkmanager.Default()
	if manager == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, ErrorResponse{Error: "network manager is not initialized"})
		return
	}
	plan, err := manager.ReconcileAllocationFirewall(c.Request.Context(), isTruthyQuery(c.Query("dry_run")))
	if err != nil {
		c.JSON(http.StatusInternalServerError, plan)
		return
	}
	c.JSON(http.StatusOK, plan)
}
