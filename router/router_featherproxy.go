package router

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/gin-gonic/gin"

	"github.com/mythicalltd/featherwings/internal/featherproxy"
	"github.com/mythicalltd/featherwings/networkmanager"
)

// featherProxyTopologyMax bounds the topology document the Panel can push.
const featherProxyTopologyMax = 8 << 20

var featherProxyServerPath = regexp.MustCompile(`^/servers/[A-Za-z0-9-]{1,64}$`)
var featherProxyAttachPath = regexp.MustCompile(`^/servers/[A-Za-z0-9-]{1,64}/attach$`)

// featherProxyAllowed lists the agent routes the Panel may reach through Wings.
func featherProxyAllowed(method, path string) bool {
	switch method {
	case http.MethodGet:
		switch path {
		case "/system", "/topology", "/peers", "/networks", "/proxies":
			return true
		}
		return featherProxyServerPath.MatchString(path)
	case http.MethodPut:
		return path == "/topology"
	case http.MethodPost:
		return featherProxyAttachPath.MatchString(path)
	case http.MethodDelete:
		return featherProxyServerPath.MatchString(path)
	}
	return false
}

// getFeatherProxy documents and forwards read-only agent requests.
// @Summary Read FeatherProxy agent state
// @Tags FeatherProxy
// @Produce json
// @Param path path string true "Agent route, for example system, topology, peers, networks, proxies, or servers/{uuid}"
// @Success 200 {object} map[string]interface{}
// @Failure 404 {object} ErrorResponse
// @Failure 502 {object} ErrorResponse
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/featherproxy/{path} [get]
func getFeatherProxy(c *gin.Context) { proxyFeatherProxy(c) }

// putFeatherProxy transactionally replaces the node's FeatherProxy topology.
// @Summary Update FeatherProxy topology
// @Tags FeatherProxy
// @Accept json
// @Produce json
// @Param path path string true "Agent route; must be topology"
// @Param topology body map[string]interface{} true "Desired FeatherProxy topology object"
// @Param approve_removal query []string false "Explicitly approve removal of a topology identity; repeat once for each identity" collectionFormat(multi)
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse
// @Failure 412 {object} ErrorResponse
// @Failure 422 {object} ErrorResponse
// @Failure 502 {object} ErrorResponse
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/featherproxy/{path} [put]
func putFeatherProxy(c *gin.Context) { proxyFeatherProxy(c) }

// postFeatherProxy attaches a server to its configured private networks.
// @Summary Attach server to FeatherProxy private networks
// @Tags FeatherProxy
// @Produce json
// @Param path path string true "Agent route, for example servers/{uuid}/attach"
// @Success 200 {object} map[string]interface{}
// @Failure 404 {object} ErrorResponse
// @Failure 502 {object} ErrorResponse
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/featherproxy/{path} [post]
func postFeatherProxy(c *gin.Context) { proxyFeatherProxy(c) }

// deleteFeatherProxy detaches a server from its private networks.
// @Summary Detach server from FeatherProxy private networks
// @Tags FeatherProxy
// @Produce json
// @Param path path string true "Agent route, for example servers/{uuid}"
// @Success 200 {object} map[string]interface{}
// @Failure 404 {object} ErrorResponse
// @Failure 502 {object} ErrorResponse
// @Failure 503 {object} ErrorResponse
// @Security NodeToken
// @Router /api/featherproxy/{path} [delete]
func deleteFeatherProxy(c *gin.Context) { proxyFeatherProxy(c) }

// proxyFeatherProxy implements the method-specific forwarding and admission logic.
func proxyFeatherProxy(c *gin.Context) {
	path := c.Param("path")
	if !featherProxyAllowed(c.Request.Method, path) {
		abortWithError(c, http.StatusNotFound, "The requested resource was not found on this server.")
		return
	}
	client, err := featherproxy.Current()
	if err != nil {
		if errors.Is(err, featherproxy.ErrDisabled) {
			abortWithError(c, http.StatusServiceUnavailable, "FeatherProxy is not enabled on this node")
			return
		}
		abortWithError(c, http.StatusServiceUnavailable, err.Error())
		return
	}

	var body io.Reader
	var topologyBody []byte
	if c.Request.Method == http.MethodPut {
		if c.Request.ContentLength > featherProxyTopologyMax {
			abortWithError(c, http.StatusRequestEntityTooLarge, "topology is too large")
			return
		}
		b, err := io.ReadAll(io.LimitReader(c.Request.Body, featherProxyTopologyMax+1))
		if err != nil {
			abortWithError(c, http.StatusBadRequest, "could not read request body")
			return
		}
		if len(b) > featherProxyTopologyMax {
			abortWithError(c, http.StatusRequestEntityTooLarge, "topology is too large")
			return
		}
		topologyBody = append([]byte(nil), b...)
		body = bytes.NewReader(b)
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	if c.Request.Method == http.MethodPut && path == "/topology" {
		manager := networkmanager.Default()
		if manager == nil {
			abortWithError(c, http.StatusServiceUnavailable, "Network Manager is not initialized")
			return
		}
		// Removal approvals are deliberately separate from the topology document:
		// omission alone must never authorize deleting a public identity.
		approvedRemovals := c.QueryArray("approve_removal")
		result, err := manager.ApplyFeatherProxyTopology(ctx, topologyBody, approvedRemovals)
		if err != nil {
			log.WithError(err).Warn("router: transactional FeatherProxy topology update failed")
			var validationErr *networkmanager.FeatherProxyTopologyValidationError
			var applyErr *networkmanager.FeatherProxyTopologyApplyError
			var staleErr *networkmanager.FeatherProxyTopologyStaleError
			var rebaseErr *networkmanager.FeatherProxyTopologyRebaseError
			var conflictErr *networkmanager.FeatherProxyTopologyConflictError
			switch {
			case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
				abortWithError(c, http.StatusGatewayTimeout, "Network Manager admission timed out; retry the request")
			case errors.As(err, &validationErr):
				abortWithError(c, http.StatusBadRequest, validationErr.Error())
			case errors.As(err, &applyErr):
				abortWithError(c, http.StatusBadGateway, applyErr.Error())
			case errors.As(err, &staleErr):
				abortWithError(c, http.StatusConflict, staleErr.Error())
			case errors.As(err, &rebaseErr):
				abortWithError(c, http.StatusPreconditionFailed, rebaseErr.Error())
			case errors.As(err, &conflictErr):
				abortWithError(c, http.StatusUnprocessableEntity, conflictErr.Error())
			default:
				abortWithError(c, http.StatusUnprocessableEntity, err.Error())
			}
			return
		}
		c.JSON(http.StatusOK, gin.H{"success": true, "revision": result.Revision, "transaction_id": result.TransactionID})
		return
	}
	res, err := client.Do(ctx, c.Request.Method, "/api/v1"+path, nil, body)
	if err != nil {
		log.WithField("error", err).Warn("router: FeatherProxy agent request failed")
		abortWithError(c, http.StatusBadGateway, "FeatherProxy agent did not answer")
		return
	}
	defer res.Body.Close()
	contentType := res.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/json"
	}
	c.Status(res.StatusCode)
	c.Header("Content-Type", contentType)
	_, _ = io.Copy(c.Writer, io.LimitReader(res.Body, 16<<20))
}

// detachPrivateNetworks asks the agent to disconnect a deleted server's
// container. It does nothing when the integration is off.
func detachPrivateNetworks(ctx context.Context, uuid string) {
	client, err := featherproxy.Current()
	if err != nil {
		if !errors.Is(err, featherproxy.ErrDisabled) {
			log.WithFields(log.Fields{"server_id": uuid, "error": err}).Warn("failed to reach FeatherProxy during server deletion")
		}
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := client.Detach(ctx, uuid); err != nil {
		log.WithFields(log.Fields{"server_id": uuid, "error": err}).Warn("failed to detach private networks during server deletion")
	}
}

func decodeTopologyRevision(raw []byte) (uint64, error) {
	var value struct { Revision uint64 `json:"revision"` }
	if err := json.Unmarshal(raw, &value); err != nil { return 0, err }
	return value.Revision, nil
}
