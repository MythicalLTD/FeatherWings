package router

import (
	"context"
	"crypto/tls"
	"net/http"
	"regexp"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/gin-gonic/gin"
	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment/docker"
	"github.com/mythicalltd/featherwings/modules"
	"github.com/mythicalltd/featherwings/modules/alwaysmotd"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/router/middleware"
	wserver "github.com/mythicalltd/featherwings/server"
)

var tokenRegex = regexp.MustCompile(`([?|&]token=)([^&]+)($|&)`)

// Timeouts for the HTTP server.
var (
	// ReadHeaderTimeout is the time a client has to send the request headers.
	ReadHeaderTimeout = 10 * time.Second
	// IdleTimeout is the time an idle keep-alive connection is kept open.
	IdleTimeout = 2 * time.Minute
	// unauthenticatedTimeout is the time a client has to send the rest of its
	// request, and to read the response, if it has not authenticated.
	unauthenticatedTimeout = 30 * time.Second
)

// NewServer returns an HTTP server for the handler with the timeouts used by
// Wings.
func NewServer(addr string, handler http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           limitUnauthenticated(handler, unauthenticatedTimeout),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: ReadHeaderTimeout,
		IdleTimeout:       IdleTimeout,
		// Pass "OPTIONS *" requests to the handler like any other request.
		DisableGeneralOptionsHandler: true,
	}
}

// limitUnauthenticated sets a deadline for reading the request and writing the
// response before any other code handles the request. middleware.ClearDeadlines
// removes the deadline once a request is authenticated.
func limitUnauthenticated(next http.Handler, timeout time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		deadline := time.Now().Add(timeout)
		_ = rc.SetReadDeadline(deadline)
		_ = rc.SetWriteDeadline(deadline)
		next.ServeHTTP(w, r)
	})
}

// maxRequestBodySize is the largest request body accepted by the endpoints used
// by the Panel, which read it into memory.
const maxRequestBodySize int64 = 16 << 20

// limitRequestBody limits the size of request bodies, except for the endpoint
// that writes the body to a file as it is read.
func limitRequestBody(limit int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Body != nil && c.FullPath() != "/api/servers/:server/files/write" {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		}
		c.Next()
	}
}

// Configure configures the routing infrastructure for this daemon instance.
func Configure(m *wserver.Manager, client remote.Client) *gin.Engine {
	gin.SetMode("release")

	router := gin.New()
	router.Use(gin.Recovery())
	if err := router.SetTrustedProxies(config.Get().Api.TrustedProxies); err != nil {
		panic(errors.WithStack(err))
	}
	observeManager(m)
	router.Use(requestMetrics())
	router.Use(middleware.AttachRequestID(), middleware.CaptureErrors(), middleware.SetAccessControlHeaders())
	router.Use(middleware.AttachServerManager(m), middleware.AttachApiClient(client))

	// Initialize module manager and register modules
	moduleManager := initializeModules(m)

	// Restore enabled modules from database
	ctx := context.Background()
	if err := moduleManager.RestoreModules(ctx, m); err != nil {
		log.WithError(err).Error("failed to restore modules from database")
	}

	router.Use(middleware.AttachModuleManager(moduleManager))
	// @todo log this into a different file so you can setup IP blocking for abusive requests and such.
	// This should still dump requests in debug mode since it does help with understanding the request
	// lifecycle and quickly seeing what was called leading to the logs. However, it isn't feasible to mix
	// this output in production and still get meaningful logs from it since they'll likely just be a huge
	// spamfest.
	router.Use(gin.LoggerWithFormatter(func(params gin.LogFormatterParams) string {
		log.WithFields(log.Fields{
			"client_ip":  params.ClientIP,
			"status":     params.StatusCode,
			"latency":    params.Latency,
			"request_id": params.Keys["request_id"],
		}).Debugf("%s %s",
			params.MethodColor()+params.Method+params.ResetColor(),
			tokenRegex.ReplaceAllString(params.Path, "$1***$3"))

		return ""
	}))

	// Public documentation endpoints
	if config.Get().Api.Docs.Enabled {
		registerDocumentationRoutes(router)
	}

	// Health probes are public; /health/ready only shows check messages to
	// authenticated callers. /metrics is protected, see getMetrics.
	router.GET("/health/live", getHealthLive)
	router.GET("/health/ready", getHealthReady)
	router.GET("/metrics", getMetrics)

	// These routes use signed URLs to validate access to the resource being requested.
	router.GET("/download/backup", getDownloadBackup)
	router.HEAD("/download/backup", getDownloadBackup)
	router.GET("/download/file", getDownloadFile)
	router.GET("/download/directory", getDownloadDirectory)
	router.HEAD("/download/file", getDownloadFile)
	router.POST("/upload/file", postServerUploadFiles)
	router.GET("/upload/chunk", getServerChunkedUpload)
	router.POST("/upload/chunk", postServerChunkedUpload)
	router.DELETE("/upload/chunk", deleteServerChunkedUpload)
	router.POST("/upload/chunk/complete", postServerChunkedUploadComplete)

	// This route is special it sits above all the other requests because we are
	// using a JWT to authorize access to it, therefore it needs to be publicly
	// accessible.
	router.GET("/api/servers/:server/ws", middleware.ServerExists(), getServerWebsocket(maxWebsocketConnections, websocketAuthenticationTimeout))

	// This request is called by another daemon when a server is going to be transferred out.
	// This request does not need the AuthorizationMiddleware as the panel should never call it
	// and requests are authenticated through a JWT the panel issues to the other daemon.
	router.POST("/api/transfers", postTransfers)

	// All the routes beyond this mount will use an authorization middleware
	// and will not be accessible without the correct Authorization header provided.
	protected := router.Group("")
	protected.Use(middleware.RequireAuthorization(), limitRequestBody(maxRequestBodySize))
	protected.POST("/api/update", postUpdateConfiguration)
	protected.GET("/api/system", getSystemInformation)
	protected.GET("/api/system/backups", getSystemBackupDestinations)
	protected.POST("/api/system/node-backup", postSystemNodeBackup)
	protected.GET("/api/system/node-backups", getSystemNodeBackups)
	protected.GET("/api/system/node-backups/:backup", getSystemNodeBackup)
	protected.GET("/api/system/node-backups/:backup/download", getSystemNodeBackupDownload)
	protected.DELETE("/api/system/node-backups/:backup", deleteSystemNodeBackup)
	// Kept backups of servers that no longer exist on this node.
	protected.DELETE("/api/backups/:server/:backup", deleteKeptBackup)
	protected.POST("/api/system/node-backup/restore", postSystemNodeBackupRestore)
	protected.POST("/api/system/self-update", postSystemSelfUpdate)
	protected.GET("/api/diagnostics", getDiagnostics)
	protected.GET("/api/system/docker/disk", getDockerDiskUsage)
	protected.DELETE("/api/system/docker/image/prune", pruneDockerImages)
	protected.GET("/api/system/ips", getSystemIps)
	protected.GET("/api/featherproxy/*path", getFeatherProxy)
	protected.PUT("/api/featherproxy/*path", putFeatherProxy)
	protected.POST("/api/featherproxy/*path", postFeatherProxy)
	protected.DELETE("/api/featherproxy/*path", deleteFeatherProxy)
	protected.GET("/api/system/utilization", getSystemUtilization)
	protected.GET("/api/system/bandwidth", getSystemBandwidth)
	protected.GET("/api/system/stats/ws", getSystemStatsWS)
	protected.GET("/api/system/logs", getSystemLogs)
	protected.GET("/api/system/logs/:file/ws", getSystemLogWS)
	protected.GET("/api/servers/utilization/ws", getServersUtilizationWS)
	protected.POST("/api/permissions/invalidate", postPermissionsInvalidate)
	protected.POST("/api/system/terminal/exec", postSystemHostCommand)

	// Configuration management routes (new, preserves comments)
	protected.GET("/api/config", getConfigRaw)
	protected.PUT("/api/config", putConfigRaw)
	protected.PATCH("/api/config/patch", patchConfig)
	protected.GET("/api/config/schema", getConfigSchema)

	protected.GET("/api/firewall/allocations", getAllocationFirewall)
	protected.POST("/api/firewall/allocations/reconcile", postAllocationFirewallReconcile)
	protected.GET("/api/network/manager/status", getNetworkManagerStatus)
	protected.GET("/api/network/manager/failover", getNetworkManagerFailover)
	protected.GET("/api/network/manager/interfaces", getNetworkManagerInterfaces)
	protected.GET("/api/network/manager/routes", getNetworkManagerRoutes)
	protected.GET("/api/network/manager/rules", getNetworkManagerRules)
	protected.GET("/api/network/manager/listeners", getNetworkManagerListeners)
	protected.GET("/api/network/manager/docker", getNetworkManagerDockerNetworks)
	protected.GET("/api/network/manager/firewall", getNetworkManagerFirewall)
	protected.GET("/api/network/manager/contract", getNetworkManagerContract)
	protected.POST("/api/network/manager/plan", postNetworkManagerPlan)
	protected.POST("/api/network/manager/apply", postNetworkManagerApply)
	protected.POST("/api/network/manager/reconcile", postNetworkManagerReconcile)
	protected.GET("/api/network/manager/transactions", getNetworkManagerTransactions)
	protected.GET("/api/network/manager/transactions/:id", getNetworkManagerTransaction)
	protected.POST("/api/network/manager/transactions/:id/rollback", postNetworkManagerTransactionRollback)
	protected.POST("/api/network/manager/transactions/:id/verify-recovery", postNetworkManagerTransactionRecovery)

	protected.GET("/api/servers", getAllServers)
	protected.POST("/api/servers", postCreateServer)
	protected.DELETE("/api/transfers/:server", deleteTransfer)
	protected.POST("/api/deauthorize-user", postDeauthorizeUser)

	// Module management routes
	protected.GET("/api/modules", getModules)
	module := protected.Group("/api/modules/:module")
	{
		module.GET("/config", getModuleConfig)
		module.PUT("/config", putModuleConfig)
		module.POST("/enable", postModuleEnable)
		module.POST("/disable", postModuleDisable)
	}

	// These are server specific routes, and require that the request be authorized, and
	// that the server exist on the Daemon.
	server := router.Group("/api/servers/:server")
	server.Use(middleware.RequireAuthorization(), middleware.ServerExists(), limitRequestBody(maxRequestBodySize))
	{
		server.GET("", getServer)
		server.DELETE("", deleteServer)

		server.GET("/logs", getServerLogs)
		server.GET("/install-logs", getServerInstallLogs)
		server.GET("/bandwidth", getServerBandwidth)
		server.POST("/power", postServerPower)
		server.POST("/commands", postServerCommands)
		server.POST("/completion", postServerCompletion)
		server.POST("/exec", postServerContainerExec)
		server.POST("/install", postServerInstall)
		server.POST("/install/abort", postServerInstallAbort)
		server.POST("/reinstall", postServerReinstall)
		server.POST("/sync", postServerSync)
		server.POST("/reconcile", postServerReconcile)
		server.POST("/ws/deny", postServerDenyWSTokens)
		server.POST("/ws/permissions", postServerWSPermissions)

		// This archive request causes the archive to start being created
		// this should only be triggered by the panel.
		server.POST("/transfer", postServerTransfer)
		server.DELETE("/transfer", deleteServerTransfer)

		// Reverse proxy routes
		server.POST("/proxy/create", postServerProxyCreate)
		server.POST("/proxy/delete", postServerProxyDelete)

		// FastDL routes
		server.GET("/fastdl", getServerFastDL)
		server.PUT("/fastdl", putServerFastDL)
		server.POST("/fastdl/enable", postServerFastDLEnable)
		server.POST("/fastdl/disable", postServerFastDLDisable)

		// Server import routes
		server.POST("/import", postServerImport)

		// Deletes all backups for a server
		server.DELETE("deleteAllBackups", deleteAllServerBackups)

		files := server.Group("/files")
		{
			files.GET("/contents", getServerFileContents)
			files.GET("/revisions", getServerFileRevisions)
			files.GET("/revisions/:revision", getServerFileRevisionContents)
			files.GET("/list-directory", getServerListDirectory)
			files.GET("/archive/list", getServerArchiveList)
			files.POST("/archive/extract", postServerArchiveExtract)
			files.PUT("/rename", putServerRenameFiles)
			files.POST("/copy", postServerCopyFile)
			files.POST("/write", postServerWriteFile)
			files.POST("/create-directory", postServerCreateDirectory)
			files.POST("/delete", postServerDeleteFiles)
			files.GET("/trash", getServerTrash)
			files.POST("/trash/restore", postServerTrashRestore)
			files.POST("/trash/delete", postServerTrashDelete)
			files.DELETE("/trash", deleteServerTrash)
			files.POST("/compress", postServerCompressFiles)
			files.POST("/decompress", postServerDecompressFiles)
			files.DELETE("/operations/:operation", deleteServerFileOperation)
			files.POST("/chmod", postServerChmodFile)
			files.GET("/search", getFilesBySearch)
			files.GET("/lines", getServerFileLines)
			files.POST("/stat", postServerFilesStat)
			files.GET("/largest-directories", getServerLargestDirectories)
			files.GET("/largest_directories", getServerLargestDirectories)
			files.POST("/create-symlink", postServerCreateSymlink)
			files.POST("/create_symlink", postServerCreateSymlink)
			files.POST("/patch", postServerFilesPatch)
			files.POST("/sqlite-query", postServerFilesSqliteQuery)
			files.POST("/sqlite_query", postServerFilesSqliteQuery)

			files.GET("/pull", middleware.RemoteDownloadEnabled(), getServerPullingFiles)
			files.POST("/pull", middleware.RemoteDownloadEnabled(), postServerPullRemoteFile)
			files.DELETE("/pull/:download", middleware.RemoteDownloadEnabled(), deleteServerPullRemoteFile)

			files.GET("/share", getServerShareJobs)
			files.POST("/share", postServerShareFile)
			files.DELETE("/share/:share", deleteServerShareJob)
		}

		backup := server.Group("/backup")
		{
			backup.GET("", getServerBackups)
			backup.POST("", postServerBackup)
			backup.POST("/:backup/restore", postServerRestoreBackup)
			backup.DELETE("/:backup", deleteServerBackup)
			backup.POST("/:backup/abort", postServerBackupAbort)
			backup.DELETE("/:backup/abort", postServerBackupAbort)
		}

		schedulesGroup := server.Group("/schedules")
		{
			schedulesGroup.GET("", getServerSchedules)
			schedulesGroup.PUT("", putServerSchedules)
			schedulesGroup.POST("/sync", postServerSchedulesSync)
			schedulesGroup.POST("/:schedule/trigger", postServerScheduleTrigger)
			schedulesGroup.POST("/:schedule/abort", postServerScheduleAbort)
			schedulesGroup.DELETE("/:schedule", deleteServerSchedule)
		}

		firewallGroup := server.Group("/firewall")
		{
			firewallGroup.GET("", getFirewallRules)
			firewallGroup.POST("", postFirewallRule)
			firewallGroup.POST("/sync", postSyncFirewallRules)
			firewallGroup.GET("/port/:port", getFirewallRulesByPort)
			firewallGroup.GET("/:rule", getFirewallRule)
			firewallGroup.PUT("/:rule", putFirewallRule)
			firewallGroup.DELETE("/:rule", deleteFirewallRule)
		}
	}

	return router
}

// initializeModules creates and registers all available modules
func initializeModules(serverManager *wserver.Manager) *modules.Manager {
	moduleManager := modules.NewManager()

	// Register AlwaysMOTD module
	alwaysMotd := alwaysmotd.New()
	if err := moduleManager.Register(alwaysMotd); err != nil {
		log.WithError(err).Fatal("failed to register AlwaysMOTD module")
	}

	// Set up port unbinder registry to allow AlwaysMOTD to register itself
	// This breaks the import cycle by using a callback pattern
	alwaysmotd.SetPortUnbinderRegistry(func(unbinder alwaysmotd.PortUnbinderFunc) {
		docker.RegisterPortUnbinder(docker.PortUnbinderFunc(unbinder))
	})

	log.Info("modules initialized")
	return moduleManager
}
