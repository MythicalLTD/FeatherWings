package router

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mythicalltd/featherwings/config"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/gin-gonic/gin"

	environmentDocker "github.com/mythicalltd/featherwings/environment/docker"
	"github.com/mythicalltd/featherwings/firewall"
	"github.com/mythicalltd/featherwings/internal/bandwidth"
	"github.com/mythicalltd/featherwings/router/downloader"
	"github.com/mythicalltd/featherwings/networkmanager"
	"github.com/mythicalltd/featherwings/router/middleware"
	"github.com/mythicalltd/featherwings/router/tokens"
	"github.com/mythicalltd/featherwings/server"
	"github.com/mythicalltd/featherwings/server/completion"
	"github.com/mythicalltd/featherwings/server/filesystem/quotas"
	"github.com/mythicalltd/featherwings/server/transfer"
)

// getServer returns metadata for a single server in the collection.
// @Summary Get server
// @Tags Servers
// @Produce json
// @Param server path string true "Server identifier"
// @Success 200 {object} server.APIResponse
// @Failure 404 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server} [get]
func getServer(c *gin.Context) {
	c.JSON(http.StatusOK, ExtractServer(c).ToAPIResponse())
}

// getServerLogs returns the logs for a given server instance.
// @Summary Tail server logs
// @Tags Servers
// @Produce json
// @Param server path string true "Server identifier"
// @Param size query int false "Number of lines" minimum(1) maximum(100)
// @Success 200 {object} router.ServerLogResponse
// @Failure 404 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/logs [get]
func getServerLogs(c *gin.Context) {
	s := middleware.ExtractServer(c)

	l, _ := strconv.Atoi(c.DefaultQuery("size", "100"))
	if l <= 0 {
		l = 100
	} else if l > 100 {
		l = 100
	}

	out, err := s.ReadLogfile(l)
	if err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}

	c.JSON(http.StatusOK, ServerLogResponse{Data: out})
}

// getServerInstallLogs reads the installation log file for a server and returns the portion after the script output section header.
// @Summary Retrieve server install logs
// @Tags Servers
// @Produce json
// @Param server path string true "Server identifier"
// @Success 200 {object} router.ServerInstallLogResponse
// @Failure 404 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/install-logs [get]
func getServerInstallLogs(c *gin.Context) {
	s := middleware.ExtractServer(c)
	ID := s.ID()

	filename := filepath.Join(config.Get().System.LogDirectory, "install", ID+".log")

	content, err := os.ReadFile(filename)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to read the log for the installation process."})
		return
	}

	// Try to find the script output section
	parts := strings.SplitN(string(content), "| Script Output\n| ------------------------------\n", 2)
	var output string
	if len(parts) == 2 {
		output = parts[1]
	} else {
		// If header not found, return full file
		output = string(content)
	}

	c.JSON(http.StatusOK, ServerInstallLogResponse{Data: output})
}

// postServerPower handles a request to control the power state of a server.
// @Summary Execute server power action
// @Tags Servers
// @Accept json
// @Param server path string true "Server identifier"
// @Param payload body router.ServerPowerRequest true "Power action"
// @Success 202 {string} string "Accepted"
// @Failure 400 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Failure 422 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/power [post]
func postServerPower(c *gin.Context) {
	s := ExtractServer(c)

	var data struct {
		Action      server.PowerAction `json:"action"`
		WaitSeconds int                `json:"wait_seconds"`
	}

	if err := c.BindJSON(&data); err != nil {
		return
	}

	if !data.Action.IsValid() {
		c.AbortWithStatusJSON(http.StatusUnprocessableEntity, gin.H{
			"error": "The power action provided was not valid, should be one of \"stop\", \"start\", \"restart\", \"kill\"",
		})
		return
	}

	// Because we route all of the actual bootup process to a separate thread we need to
	// check the suspension status here, otherwise the user will hit the endpoint and then
	// just sit there wondering why it returns a success but nothing actually happens.
	//
	// We don't really care about any of the other actions at this point, they'll all result
	// in the process being stopped, which should have happened anyways if the server is suspended.
	if (data.Action == server.PowerActionStart || data.Action == server.PowerActionRestart) && s.IsSuspended() {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
			"error": "Cannot start or restart a server that is suspended.",
		})
		return
	}

	// Pass the actual heavy processing off to a separate thread to handle so that
	// we can immediately return a response from the server. Some of these actions
	// can take quite some time, especially stopping or restarting.
	go func(s *server.Server) {
		if data.WaitSeconds < 0 || data.WaitSeconds > 300 {
			data.WaitSeconds = 30
		}
		if err := s.HandlePowerAction(data.Action, data.WaitSeconds); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				s.Log().WithField("action", data.Action).WithField("error", err).Warn("could not process server power action")
			} else if errors.Is(err, server.ErrIsRunning) {
				// Do nothing, this isn't something we care about for logging,
			} else {
				s.Log().WithFields(log.Fields{"action": data.Action, "wait_seconds": data.WaitSeconds, "error": err}).
					Error("encountered error processing a server power action in the background")
			}
		}
	}(s)

	c.Status(http.StatusAccepted)
}

// postServerCommands sends an array of commands to a running server instance.
// @Summary Send console commands
// @Tags Servers
// @Accept json
// @Param server path string true "Server identifier"
// @Param payload body router.ServerCommandsRequest true "Commands"
// @Success 204 "No Content"
// @Failure 400 {object} ErrorResponse
// @Failure 502 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/commands [post]
func postServerCommands(c *gin.Context) {
	s := ExtractServer(c)

	if running, err := s.Environment.IsRunning(c.Request.Context()); err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	} else if !running {
		c.AbortWithStatusJSON(http.StatusBadGateway, gin.H{
			"error": "Cannot send commands to a stopped server instance.",
		})
		return
	}

	var data struct {
		Commands []string `json:"commands"`
	}
	// BindJSON sends 400 if the request fails, all we need to do is return
	if err := c.BindJSON(&data); err != nil {
		return
	}

	if len(data.Commands) > maxCommands {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
			"error": "Too many commands were provided in a single request.",
		})
		return
	}

	for _, command := range data.Commands {
		if err := s.Environment.SendCommand(command); err != nil {
			s.Log().WithFields(log.Fields{"command": command, "error": err}).Warn("failed to send command to server instance")
		}
	}

	c.Status(http.StatusNoContent)
}

// postServerCompletion returns console Tab-completion suggestions for a partial line.
// @Summary Console Tab completion
// @Tags Servers
// @Accept json
// @Produce json
// @Param server path string true "Server identifier"
// @Param payload body completion.Request true "Partial console line"
// @Success 200 {object} completion.Response
// @Failure 400 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/completion [post]
func postServerCompletion(c *gin.Context) {
	s := ExtractServer(c)

	var req completion.Request
	if err := c.BindJSON(&req); err != nil {
		return
	}

	c.JSON(http.StatusOK, s.ConsoleSuggest(req))
}

// postServerContainerExec runs a shell command inside the server Docker container via docker exec.
// @Summary Execute shell command in container
// @Description Runs a one-shot /bin/sh -c command inside the running server container and returns stdout/stderr/exit code.
// @Tags Servers
// @Accept json
// @Produce json
// @Param server path string true "Server identifier"
// @Param payload body router.ServerExecRequest true "Exec request"
// @Success 200 {object} router.ServerExecResponse
// @Failure 400 {object} ErrorResponse
// @Failure 502 {object} ErrorResponse
// @Failure 504 {object} router.ServerExecResponse
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/exec [post]
func postServerContainerExec(c *gin.Context) {
	s := ExtractServer(c)

	if running, err := s.Environment.IsRunning(c.Request.Context()); err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	} else if !running {
		c.AbortWithStatusJSON(http.StatusBadGateway, gin.H{
			"error": "Cannot execute shell commands on a stopped server instance.",
		})
		return
	}

	var data ServerExecRequest
	if err := c.BindJSON(&data); err != nil {
		return
	}

	data.Command = strings.TrimSpace(data.Command)
	if data.Command == "" {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
			"error": "Command cannot be blank.",
		})
		return
	}
	if len(data.Command) > 4096 {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
			"error": "Command exceeds maximum length of 4096 characters.",
		})
		return
	}

	dockerEnv, ok := s.Environment.(*environmentDocker.Environment)
	if !ok {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
			"error": "Container shell execution is only supported for Docker environments.",
		})
		return
	}

	timeout := time.Duration(data.TimeoutSeconds) * time.Second
	result, err := dockerEnv.Exec(c.Request.Context(), data.Command, timeout)
	if err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}

	response := ServerExecResponse{
		ExitCode:   result.ExitCode,
		Stdout:     result.Stdout,
		Stderr:     result.Stderr,
		DurationMs: result.DurationMs,
		TimedOut:   result.TimedOut,
	}

	if result.TimedOut {
		c.AbortWithStatusJSON(http.StatusGatewayTimeout, response)
		return
	}

	c.JSON(http.StatusOK, response)
}

// postServerSync triggers a re-sync of the given server against the panel.
// @Summary Sync server state
// @Tags Servers
// @Param server path string true "Server identifier"
// @Success 204 "No Content"
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/sync [post]
func postServerSync(c *gin.Context) {
	s := ExtractServer(c)

	if err := s.Sync(); err != nil {
		var allocationErr *networkmanager.AllocationConflictError
		if errors.As(err, &allocationErr) {
			c.AbortWithStatusJSON(http.StatusConflict, gin.H{
				"error": allocationErr.Error(),
				"conflicts": allocationErr.Conflicts,
			})
			return
		}
		middleware.CaptureAndAbort(c, err)
		return
	}

	// Clean up firewall rules for ports that are no longer allocated to this server
	allocations := s.Config().AllocationsSnapshot()
	validPorts := make(map[int]bool)

	// Add default mapping port
	if allocations.DefaultMapping != nil {
		validPorts[allocations.DefaultMapping.Port] = true
	}

	// Add all mapped ports
	for _, ports := range allocations.Mappings {
		for _, port := range ports {
			validPorts[port] = true
		}
	}

	firewallMgr := firewall.NewManager()
	if err := firewallMgr.CleanupInvalidPortRules(s.ID(), validPorts); err != nil {
		log.WithError(err).WithField("server", s.ID()).Warn("failed to cleanup invalid firewall rules during sync")
	}

	c.Status(http.StatusNoContent)
}

// postServerReconcile forces Docker runtime reconciliation for a server that is
// stuck in starting/stopping or otherwise desynchronized from containerd.
// @Summary Force runtime reconcile
// @Tags Servers
// @Param server path string true "Server identifier"
// @Success 200 {object} map[string]interface{}
// @Failure 409 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/reconcile [post]
func postServerReconcile(c *gin.Context) {
	s := ExtractServer(c)

	ctx, cancel := context.WithTimeout(c.Request.Context(), 45*time.Second)
	defer cancel()

	result, err := s.ForceReconcile(ctx)
	if err != nil {
		if errors.Is(err, server.ErrServerIsInstalling) ||
			errors.Is(err, server.ErrServerIsTransferring) ||
			errors.Is(err, server.ErrServerIsRestoring) {
			c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": err.Error()})
			return
		}
		middleware.CaptureAndAbort(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"action":  result.Action,
		"status":  result.Status,
		"message": result.Message,
		"state":   s.Environment.State(),
		"runtime": s.Runtime(),
	})
}

// postServerImport imports server files from a remote SFTP or FTP server.
// @Summary Import server files
// @Tags Servers
// @Accept json
// @Produce json
// @Param server path string true "Server identifier"
// @Param payload body object true "Import request" example({"user":"username","password":"password","hote":"example.com","port":22,"srclocation":"/path/to/source","dstlocation":"/path/to/destination","wipe":false,"type":"sftp"})
// @Success 202 "Accepted"
// @Failure 400 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/import [post]
func postServerImport(c *gin.Context) {
	s := ExtractServer(c)
	var data struct {
		User        string `json:"user" binding:"required"`
		Password    string `json:"password" binding:"required"`
		Hote        string `json:"hote" binding:"required"`
		Port        int    `json:"port" binding:"required,min=1,max=65535"`
		Srclocation string `json:"srclocation" binding:"required"`
		Dstlocation string `json:"dstlocation" binding:"required"`
		Wipe        bool   `json:"wipe"`
		Type        string `json:"type" binding:"required,oneof=sftp ftp"`
	}
	if err := c.BindJSON(&data); err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}

	if s.ExecutingPowerAction() {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"error": "Cannot execute server import event while another power action is running.",
		})
		return
	}

	go func(s *server.Server) {
		if err := s.ImportNew(data.User, data.Password, data.Hote, data.Port, data.Srclocation, data.Dstlocation, data.Type, data.Wipe); err != nil {
			s.Log().WithField("error", err).Error("failed to complete server import process")
		}
	}(s)

	c.Status(http.StatusAccepted)
}

// postServerInstall performs a server installation in a background thread.
// @Summary Trigger server install
// @Tags Servers
// @Param server path string true "Server identifier"
// @Success 202 {string} string "Accepted"
// @Failure 409 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/install [post]
func postServerInstall(c *gin.Context) {
	s := ExtractServer(c)

	if s.IsInProtectedState() {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"error": "This server is already being installed, transferred or restored.",
		})
		return
	}

	go func(s *server.Server) {
		s.Log().Info("syncing server state with remote source before executing installation process")
		if err := s.Sync(); err != nil {
			s.Log().WithField("error", err).Error("failed to sync server state with Panel")
			return
		}

		if err := s.Install(); err != nil {
			s.Log().WithField("error", err).Error("failed to execute server installation process")
		}
	}(s)

	c.Status(http.StatusAccepted)
}

// postServerReinstall reinstalls a server.
// @Summary Reinstall server
// @Tags Servers
// @Param server path string true "Server identifier"
// @Success 202 {string} string "Accepted"
// @Failure 409 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/reinstall [post]
func postServerReinstall(c *gin.Context) {
	s := ExtractServer(c)

	if s.ExecutingPowerAction() {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"error": "Cannot execute server reinstall event while another power action is running.",
		})
		return
	}

	if s.IsInProtectedState() {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"error": "This server is already being installed, transferred or restored.",
		})
		return
	}

	go func(s *server.Server) {
		if err := s.Reinstall(); err != nil {
			s.Log().WithField("error", err).Error("failed to complete server re-install process")
		}
	}(s)

	c.Status(http.StatusAccepted)
}

// deleteServer deletes a server from the wings daemon and dissociates its objects.
// @Summary Delete server
// @Tags Servers
// @Param server path string true "Server identifier"
// @Success 204 "No Content"
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server} [delete]
func deleteServer(c *gin.Context) {
	s := middleware.ExtractServer(c)
	ID := s.ID()
	// Immediately suspend the server to prevent a user from attempting
	// to start it while this process is running.
	s.Config().SetSuspended(true)

	// Notify all websocket clients that the server is being deleted.
	// This is useful for two reasons, one to tell clients not to bother
	// retrying to connect to the websocket.  And two, for transfers when
	// the server has been successfully transferred to another node, and
	// the client needs to switch to the new node.
	if s.IsTransferring() {
		s.Events().Publish(server.TransferStatusEvent, transfer.StatusCompleted)
	}
	s.Events().Publish(server.DeletedEvent, nil)

	s.CleanupForDestroy()

	// Remove any pending remote file downloads for the server.
	for _, dl := range downloader.ByServer(s.ID()) {
		dl.Cancel()
	}

	// Remove the install log from this server
	filename := filepath.Join(config.Get().System.LogDirectory, "install", ID+".log")
	err := os.Remove(filename)
	if err != nil && !os.IsNotExist(err) {
		log.WithFields(log.Fields{"server_id": ID, "error": err}).Warn("failed to remove server install log during deletion process")
	}

	// Drop the in-memory network counters; stored days expire on their own and the
	// panel keeps its own copy.
	bandwidth.Default().Forget(ID)

	// Remove all firewall rules for this server
	{
		firewallMgr := firewall.NewManager()
		if err := firewallMgr.DeleteAllRulesForServer(ID); err != nil {
			log.WithFields(log.Fields{"server_id": ID, "error": err}).Warn("failed to delete firewall rules during server deletion")
		}
	}

	// Disconnect the container from its FeatherProxy private networks. The
	// agent also notices the container going away, so failures only get logged.
	detachPrivateNetworks(c.Request.Context(), ID)

	// Clean up proxy configurations and certificates for this server
	serverIP := s.Config().Allocations.DefaultMapping.Ip
	if serverIP != "" {
		cleanupServerProxies(serverIP, s.Log())
	}

	// Remove all server backups unless config setting is specified, or the panel
	// asked to keep them so a new server can be created from them later.
	keepBackups := isTruthyQuery(c.Query("keep_backups"))
	if keepBackups {
		c.Header("X-FeatherWings-Backups-Kept", "1")
	}
	if config.Get().System.Backups.RemoveBackupsOnServerDelete == true && !keepBackups {
		if err := s.RemoveAllServerBackups(); err != nil {
			middleware.CaptureAndAbort(c, err)
			return
		}
	}

	// Destroy the environment; in Docker this will handle a running container and
	// forcibly terminate it before removing the container, so we do not need to handle
	// that here.
	if err := s.Environment.Destroy(); err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}

	// Once the environment is terminated, remove the server files from the system. This is
	// done in a separate process since failure is not the end of the world and can be
	// manually cleaned up after the fact.
	//
	// In addition, servers with large amounts of files can take some time to finish deleting,
	// so we don't want to block the HTTP call while waiting on this.
	//
	// Only skip file removal when:
	//   1. shared storage pooling is explicitly enabled,
	//   2. the pool has a name configured, and
	//   3. this server is actively being transferred.
	//
	// This avoids preserving data for ordinary server deletions.
	pool := config.Get().System.Transfers.StoragePool
	skipFileRemoval := pool.Enabled && pool.PoolName != "" && s.IsTransferring()
	if !skipFileRemoval {
		go func(s *server.Server) {
			fs := s.Filesystem()
			p := fs.Path()
			_ = fs.UnixFS().Close()
			if err := os.RemoveAll(p); err != nil {
				log.WithFields(log.Fields{"path": p, "error": err}).Warn("failed to remove server files during deletion process")
			}

			if config.Get().System.Quotas.Enabled {
				if err := quotas.DelQuota(s.Config().Uuid); err != nil {
					log.WithFields(log.Fields{"server_id": s.Config().Pid, "error": err}).
						Warn("failed to remove quota during deletion process")
				}
			}
		}(s)
	}

	// remove hanging machine-id file for the server when removing
	go func(s *server.Server) {
		if err := os.Remove(filepath.Join(config.Get().System.MachineID.Directory, s.ID())); err != nil {
			log.WithFields(log.Fields{"server_id": s.ID(), "error": err}).
				Warn("failed to remove machine-id file for server")
		}
	}(s)

	middleware.ExtractManager(c).Remove(func(server *server.Server) bool {
		return server.ID() == s.ID()
	})

	c.Status(http.StatusNoContent)
}

// postServerDenyWSTokens adds websocket JTIs to the deny list preventing reuse.
//
// deprecated: prefer /api/deauthorize-user
// @Summary Invalidate websocket tokens
// @Tags Servers
// @Accept json
// @Param server path string true "Server identifier"
// @Param payload body router.ServerDenyTokenRequest true "Tokens"
// @Success 204 "No Content"
// @Failure 400 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/ws/deny [post]
func postServerDenyWSTokens(c *gin.Context) {
	var data struct {
		JTIs []string `json:"jtis"`
	}

	if err := c.BindJSON(&data); err != nil {
		return
	}

	for _, jti := range data.JTIs {
		tokens.DenyJTI(jti)
	}

	c.Status(http.StatusNoContent)
}

// deleteAllServerBackups removes all backups for the specified server.
// @Summary Delete all server backups
// @Tags Servers
// @Param server path string true "Server identifier"
// @Success 204 "No Content"
// @Failure 500 {object} ErrorResponse
// @Security NodeToken
// @Router /api/servers/{server}/deleteAllBackups [delete]
func deleteAllServerBackups(c *gin.Context) {
	s := ExtractServer(c)

	if err := s.RemoveAllServerBackups(); err != nil {
		middleware.CaptureAndAbort(c, err)
	} else {
		c.Status(http.StatusNoContent)
	}
}

// isTruthyQuery reports whether a query string flag is set to a true value.
func isTruthyQuery(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
