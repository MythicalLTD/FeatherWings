package router

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/mythicalltd/featherwings/firewall/allocfw"
	"github.com/mythicalltd/featherwings/networkmanager"
)

type networkManagerAllocationFirewallPlan = allocfw.Plan

type networkManagerContractRequest struct {
	Contract networkmanager.Contract `json:"contract"`
	ApproveRemovals []string `json:"approve_removals,omitempty"`
}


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


// networkManagerStatus loads the manager snapshot shared by the read-only inventory endpoints.
func networkManagerStatus(c *gin.Context) (*networkmanager.Manager, networkmanager.Status, bool) {
	manager := networkmanager.Default()
	if manager == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, ErrorResponse{Error: "network manager is not initialized"})
		return nil, networkmanager.Status{}, false
	}
	status, err := manager.Status(c.Request.Context())
	if err != nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, ErrorResponse{Error: err.Error()})
		return nil, networkmanager.Status{}, false
	}
	return manager, status, true
}

// getNetworkManagerInterfaces returns the host interface inventory.
// @Summary Network Manager interfaces
// @Tags Network
// @Produce json
// @Success 200 {array} networkmanager.Interface
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/interfaces [get]
func getNetworkManagerInterfaces(c *gin.Context) {
	_, status, ok := networkManagerStatus(c)
	if ok { c.JSON(http.StatusOK, status.Host.Interfaces) }
}

// getNetworkManagerRoutes returns the host route inventory.
// @Summary Network Manager routes
// @Tags Network
// @Produce json
// @Success 200 {array} networkmanager.Route
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/routes [get]
func getNetworkManagerRoutes(c *gin.Context) {
	_, status, ok := networkManagerStatus(c)
	if ok { c.JSON(http.StatusOK, status.Host.Routes) }
}

// getNetworkManagerRules returns the host policy-routing rules.
// @Summary Network Manager policy routing rules
// @Tags Network
// @Produce json
// @Success 200 {array} networkmanager.RoutingRule
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/rules [get]
func getNetworkManagerRules(c *gin.Context) {
	_, status, ok := networkManagerStatus(c)
	if ok { c.JSON(http.StatusOK, status.Host.Rules) }
}

// getNetworkManagerListeners returns the host listener inventory and completeness flag.
// @Summary Network Manager listeners
// @Tags Network
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/listeners [get]
func getNetworkManagerListeners(c *gin.Context) {
	_, status, ok := networkManagerStatus(c)
	if ok {
		c.JSON(http.StatusOK, gin.H{"complete": status.Host.ListenerInventoryComplete, "listeners": status.Host.Listeners, "protected_ports": status.ProtectedPorts})
	}
}

// getNetworkManagerDockerNetworks returns the Docker network inventory.
// @Summary Network Manager Docker networks
// @Tags Network
// @Produce json
// @Success 200 {array} networkmanager.DockerNetwork
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/docker [get]
func getNetworkManagerDockerNetworks(c *gin.Context) {
	_, status, ok := networkManagerStatus(c)
	if ok { c.JSON(http.StatusOK, status.Host.DockerNetworks) }
}

// getNetworkManagerFirewall returns the detected host firewall capabilities.
// @Summary Network Manager firewall status
// @Tags Network
// @Produce json
// @Success 200 {object} networkmanager.FirewallSnapshot
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/firewall [get]
func getNetworkManagerFirewall(c *gin.Context) {
	_, status, ok := networkManagerStatus(c)
	if ok { c.JSON(http.StatusOK, status.Host.Firewall) }
}

// getNetworkManagerContract returns the persisted Network Manager contract.
// @Summary Network Manager contract
// @Tags Network
// @Produce json
// @Success 200 {object} networkmanager.Contract
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/contract [get]
func getNetworkManagerContract(c *gin.Context) {
	manager := networkmanager.Default()
	if manager == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, ErrorResponse{Error: "network manager is not initialized"})
		return
	}
	c.JSON(http.StatusOK, manager.CurrentContract())
}


// postNetworkManagerPlan validates and prepares a contract without changing host state.
// @Summary Plan Network Manager contract changes
// @Tags Network
// @Accept json
// @Produce json
// @Param request body networkManagerContractRequest true "Desired contract and explicit removal approvals"
// @Success 200 {object} networkmanager.PreparedTransaction
// @Failure 400 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/plan [post]
func postNetworkManagerPlan(c *gin.Context) {
	manager := networkmanager.Default()
	if manager == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, ErrorResponse{Error: "network manager is not initialized"})
		return
	}
	var request networkManagerContractRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		c.AbortWithStatusJSON(http.StatusBadRequest, ErrorResponse{Error: "invalid Network Manager contract request"})
		return
	}
	plan, err := manager.PlanContract(c.Request.Context(), request.Contract, request.ApproveRemovals)
	if err != nil {
		c.AbortWithStatusJSON(http.StatusConflict, ErrorResponse{Error: err.Error()})
		return
	}
	c.JSON(http.StatusOK, plan)
}

// postNetworkManagerApply applies a contract through the transactional driver coordinator.
// @Summary Apply Network Manager contract changes
// @Tags Network
// @Accept json
// @Produce json
// @Param request body networkManagerContractRequest true "Desired contract and explicit removal approvals"
// @Success 200 {object} networkmanager.TransactionResult
// @Failure 400 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/apply [post]
func postNetworkManagerApply(c *gin.Context) {
	manager := networkmanager.Default()
	if manager == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, ErrorResponse{Error: "network manager is not initialized"})
		return
	}
	var request networkManagerContractRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		c.AbortWithStatusJSON(http.StatusBadRequest, ErrorResponse{Error: "invalid Network Manager contract request"})
		return
	}
	result, err := manager.ApplyContract(c.Request.Context(), nil, request.Contract, request.ApproveRemovals)
	if err != nil {
		c.AbortWithStatusJSON(http.StatusConflict, ErrorResponse{Error: err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}


// getNetworkManagerTransactions returns the durable, bounded transaction history.
// @Summary Network Manager transaction history
// @Tags Network
// @Produce json
// @Success 200 {array} networkmanager.TransactionRecord
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/transactions [get]
func getNetworkManagerTransactions(c *gin.Context) {
 manager:=networkmanager.Default()
 if manager==nil { c.AbortWithStatusJSON(http.StatusServiceUnavailable,ErrorResponse{Error:"network manager is not initialized"});return }
 records,err:=manager.ListTransactions(c.Request.Context())
 if err!=nil { c.AbortWithStatusJSON(http.StatusServiceUnavailable,ErrorResponse{Error:err.Error()});return }
 c.JSON(http.StatusOK,records)
}

// getNetworkManagerTransaction returns a single transaction record.
// @Summary Get Network Manager transaction
// @Tags Network
// @Produce json
// @Param id path string true "Transaction ID"
// @Success 200 {object} networkmanager.TransactionRecord
// @Failure 404 {object} ErrorResponse
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/transactions/{id} [get]
func getNetworkManagerTransaction(c *gin.Context) {
 manager:=networkmanager.Default()
 if manager==nil { c.AbortWithStatusJSON(http.StatusServiceUnavailable,ErrorResponse{Error:"network manager is not initialized"});return }
 record,found,err:=manager.GetTransaction(c.Request.Context(),c.Param("id"))
 if err!=nil { c.AbortWithStatusJSON(http.StatusServiceUnavailable,ErrorResponse{Error:err.Error()});return }
 if !found { c.AbortWithStatusJSON(http.StatusNotFound,ErrorResponse{Error:"network transaction not found"});return }
 c.JSON(http.StatusOK,record)
}

// postNetworkManagerTransactionRollback explicitly restores the previous contract.
// @Summary Roll back a Network Manager transaction
// @Tags Network
// @Produce json
// @Param id path string true "Transaction ID"
// @Success 200 {object} networkmanager.TransactionResult
// @Failure 404 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/transactions/{id}/rollback [post]
func postNetworkManagerTransactionRollback(c *gin.Context) {
 manager:=networkmanager.Default()
 if manager==nil { c.AbortWithStatusJSON(http.StatusServiceUnavailable,ErrorResponse{Error:"network manager is not initialized"});return }
 result,err:=manager.RollbackTransaction(c.Request.Context(),c.Param("id"))
 if err!=nil {
  status:=http.StatusConflict
  if errors.Is(err,networkmanager.ErrTransactionNotFound) { status=http.StatusNotFound }
  c.AbortWithStatusJSON(status,ErrorResponse{Error:err.Error()});return
 }
 c.JSON(http.StatusOK,result)
}


// getNetworkManagerFailover returns the latest path health and failover state.
// @Summary Network Manager failover status
// @Tags Network
// @Produce json
// @Success 200 {array} networkmanager.FailoverStatus
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/failover [get]
func getNetworkManagerFailover(c *gin.Context) {
	manager := networkmanager.Default()
	if manager == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, ErrorResponse{Error: "network manager is not initialized"})
		return
	}
	c.JSON(http.StatusOK, manager.FailoverStatuses())
}

// postNetworkManagerTransactionRecovery verifies that an interrupted transaction
// has returned to its previous host state before allowing further mutations.
// @Summary Verify or explicitly repair interrupted Network Manager transaction recovery
// @Description Verification is read-only by default. Set repair=true to authorize a mutating nftables repair before verification.
// @Tags Network
// @Produce json
// @Param id path string true "Transaction ID"
// @Param repair query bool false "Explicitly repair a pending nftables batch before verification"
// @Success 200 {object} networkmanager.TransactionRecoveryStatus
// @Failure 404 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse
// @Security NodeToken
// @Router /api/network/manager/transactions/{id}/verify-recovery [post]
func postNetworkManagerTransactionRecovery(c *gin.Context){
	manager:=networkmanager.Default()
	if manager==nil{c.AbortWithStatusJSON(http.StatusServiceUnavailable,ErrorResponse{Error:"network manager is not initialized"});return}
	var status networkmanager.TransactionRecoveryStatus
	var err error
	if c.Query("repair")=="1"||c.Query("repair")=="true"{
		status,err=manager.RepairInterruptedTransaction(c.Request.Context(),c.Param("id"))
	}else{
		status,err=manager.VerifyInterruptedTransaction(c.Request.Context(),c.Param("id"))
	}
	if err!=nil{
		code:=http.StatusConflict
		if errors.Is(err,networkmanager.ErrTransactionNotPendingRecovery){code=http.StatusNotFound}
		c.AbortWithStatusJSON(code,ErrorResponse{Error:err.Error()});return
	}
	c.JSON(http.StatusOK,status)
}

