package config

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"emperror.dev/errors"
)

const panelAPITimeout = 30 * time.Second

// PanelAPI is a minimal FeatherPanel admin API client authenticated with an API key.
type PanelAPI struct {
	BaseURL       string
	APIKey        string
	AllowInsecure bool
	HTTPClient    *http.Client
}

// PanelLocation is a game server location from the panel.
type PanelLocation struct {
	ID          int    `json:"id"`
	Name        string `json:"name"`
	Short       string `json:"short"`
	Type        string `json:"type"`
	Description string `json:"description"`
	FlagCode    string `json:"flag_code"`
}

// CreatePanelLocationRequest is the body for PUT /api/admin/locations.
type CreatePanelLocationRequest struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
	FlagCode    string `json:"flag_code,omitempty"`
}

// PanelNode is the node payload returned when creating a node.
type PanelNode struct {
	ID             int    `json:"id"`
	UUID           string `json:"uuid"`
	Name           string `json:"name"`
	FQDN           string `json:"fqdn"`
	LocationID     int    `json:"location_id"`
	DaemonTokenID  string `json:"daemon_token_id"`
	DaemonToken    string `json:"daemon_token"`
	DaemonListen   int    `json:"daemonListen"`
	DaemonType     string `json:"daemon_type"`
	PublicIPv4     string `json:"public_ip_v4"`
}

// CreatePanelNodeRequest is the body for PUT /api/admin/nodes.
type CreatePanelNodeRequest struct {
	Name               string  `json:"name"`
	Description        string  `json:"description,omitempty"`
	FQDN               string  `json:"fqdn"`
	LocationID         int     `json:"location_id"`
	Public             int     `json:"public"`
	Scheme             string  `json:"scheme"`
	BehindProxy        int     `json:"behind_proxy"`
	MaintenanceMode    int     `json:"maintenance_mode"`
	Memory             int     `json:"memory"`
	MemoryOverallocate int     `json:"memory_overallocate"`
	Disk               int     `json:"disk"`
	DiskOverallocate   int     `json:"disk_overallocate"`
	UploadSize         int     `json:"upload_size"`
	DaemonListen       int     `json:"daemonListen"`
	DaemonSFTP         int     `json:"daemonSFTP"`
	FastDLPort         int     `json:"fastdl_port"`
	DaemonBase         string  `json:"daemonBase"`
	DaemonType         string  `json:"daemon_type,omitempty"`
	PublicIPv4         *string `json:"public_ip_v4"`
	PublicIPv6         *string `json:"public_ip_v6"`
	SFTPSubdomain      *string `json:"sftp_subdomain"`
}

// PanelAPIClientInfo describes an API key and the user it belongs to.
type PanelAPIClientInfo struct {
	ID        int
	Name      string
	Username  string
	UserEmail string
}

// OAuth2DeviceStartResponse is returned by POST /api/user/api-clients/oauth2/device.
type OAuth2DeviceStartResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// OAuth2DeviceTokenResponse contains credentials returned after a device grant is approved.
type OAuth2DeviceTokenResponse struct {
	TokenType         string `json:"token_type"`
	PublicKey         string `json:"public_key"`
	PrivateKey        string `json:"private_key"`
	AuthorizationCode string `json:"authorization_code"`
	IssuedAt          string `json:"issued_at"`
}

// OAuth2DevicePollResult reports the state of a device token poll.
type OAuth2DevicePollResult struct {
	Status      string
	Interval    int
	Credentials *OAuth2DeviceTokenResponse
}

type panelEnvelope struct {
	Success      bool            `json:"success"`
	Message      string          `json:"message"`
	Data         json.RawMessage `json:"data"`
	Error        bool            `json:"error"`
	ErrorMessage string          `json:"error_message"`
	ErrorCode    panelString     `json:"error_code"`
}

type panelString string

func (s *panelString) UnmarshalJSON(raw []byte) error {
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		*s = panelString(str)
		return nil
	}
	var number json.Number
	if err := json.Unmarshal(raw, &number); err == nil {
		*s = panelString(number.String())
		return nil
	}
	if string(raw) == "null" {
		*s = ""
		return nil
	}
	return errors.Errorf("expected string, number, or null")
}

// NewPanelAPI creates a panel API client with a normalized base URL.
func NewPanelAPI(baseURL, apiKey string, allowInsecure bool) *PanelAPI {
	return &PanelAPI{
		BaseURL:       NormalizePanelURL(baseURL),
		APIKey:        strings.TrimSpace(apiKey),
		AllowInsecure: allowInsecure,
		HTTPClient:    newPanelHTTPClient(allowInsecure),
	}
}

// NormalizePanelURL returns the panel origin (scheme + host, optional port) with no path or query.
func NormalizePanelURL(baseURL string) string {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return ""
	}

	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return strings.TrimRight(baseURL, "/")
	}

	return parsed.Scheme + "://" + parsed.Host
}

func newPanelHTTPClient(allowInsecure bool) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if allowInsecure {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
	}
	return &http.Client{
		Timeout:   panelAPITimeout,
		Transport: transport,
	}
}

// ResolveAPIClient checks the API key against the panel and returns who it
// belongs to. publicKey identifies the key's own entry, so it can be deleted
// once it is no longer needed. The ID is 0 when that entry was not found.
func (api *PanelAPI) ResolveAPIClient(ctx context.Context, publicKey string) (*PanelAPIClientInfo, error) {
	var session struct {
		User struct {
			Username string `json:"username"`
			Email    string `json:"email"`
		} `json:"user_info"`
	}
	if err := api.getJSON(ctx, "/api/user/session", &session); err != nil {
		return nil, err
	}

	info := &PanelAPIClientInfo{
		Username:  session.User.Username,
		UserEmail: session.User.Email,
	}
	// The key works at this point. Failing to find its entry only means it
	// cannot be cleaned up automatically, which the caller reports.
	if id, name, err := api.findAPIClient(ctx, publicKey); err == nil {
		info.ID, info.Name = id, name
	}
	return info, nil
}

// findAPIClient returns the ID and name of the user's API client with the
// given public key. The list only contains a preview of each key, so matches
// are confirmed against the full entry.
func (api *PanelAPI) findAPIClient(ctx context.Context, publicKey string) (int, string, error) {
	publicKey = strings.TrimSpace(publicKey)
	if publicKey == "" {
		return 0, "", errors.New("panel: no public key to look up")
	}
	for page := 1; ; page++ {
		var list struct {
			Clients []struct {
				ID      int    `json:"id"`
				Preview string `json:"public_key_preview"`
			} `json:"api_clients"`
			Pagination struct {
				HasNext bool `json:"has_next"`
			} `json:"pagination"`
		}
		if err := api.getJSON(ctx, fmt.Sprintf("/api/user/api-clients?page=%d&limit=100", page), &list); err != nil {
			return 0, "", err
		}
		for _, c := range list.Clients {
			// Panels before v1.6.0 do not send a preview.
			if !strings.HasPrefix(publicKey, c.Preview) {
				continue
			}
			var client struct {
				ID        int    `json:"id"`
				Name      string `json:"name"`
				PublicKey string `json:"public_key"`
			}
			if err := api.getJSON(ctx, fmt.Sprintf("/api/user/api-clients/%d", c.ID), &client); err != nil {
				return 0, "", err
			}
			if client.PublicKey == publicKey {
				return client.ID, client.Name, nil
			}
		}
		if !list.Pagination.HasNext || len(list.Clients) == 0 {
			return 0, "", errors.New("panel: API client not found")
		}
	}
}

// StartOAuth2Device starts the callback-less OAuth2 device authorization flow.
func StartOAuth2Device(ctx context.Context, baseURL string, payload map[string]string, allowInsecure bool) (*OAuth2DeviceStartResponse, error) {
	var data OAuth2DeviceStartResponse
	if err := requestPanelJSON(ctx, newPanelHTTPClient(allowInsecure), http.MethodPost, NormalizePanelURL(baseURL)+"/api/user/api-clients/oauth2/device", payload, "", &data); err != nil {
		return nil, err
	}
	if strings.TrimSpace(data.DeviceCode) == "" || strings.TrimSpace(data.UserCode) == "" {
		return nil, errors.New("panel: OAuth2 device start response did not include a device code")
	}
	if data.Interval <= 0 {
		data.Interval = 5
	}
	return &data, nil
}

// PollOAuth2Device polls the callback-less OAuth2 device flow until it is approved, denied, pending, or expired.
func PollOAuth2Device(ctx context.Context, baseURL, deviceCode string, allowInsecure bool) (*OAuth2DevicePollResult, error) {
	var data OAuth2DeviceTokenResponse
	err := requestPanelJSON(
		ctx,
		newPanelHTTPClient(allowInsecure),
		http.MethodPost,
		NormalizePanelURL(baseURL)+"/api/user/api-clients/oauth2/device/token",
		map[string]string{"device_code": deviceCode},
		"",
		&data,
	)
	if err == nil {
		if strings.TrimSpace(data.PublicKey) == "" || strings.TrimSpace(data.PrivateKey) == "" {
			return nil, errors.New("panel: OAuth2 device token response did not include API credentials")
		}
		return &OAuth2DevicePollResult{
			Status:      "approved",
			Credentials: &data,
		}, nil
	}

	var apiErr *PanelAPIError
	if stderrors.As(err, &apiErr) {
		status := apiErr.Code
		interval := 0
		var extra struct {
			Error    string `json:"error"`
			Interval int    `json:"interval"`
		}
		if len(apiErr.Data) > 0 {
			_ = json.Unmarshal(apiErr.Data, &extra)
			if strings.TrimSpace(extra.Error) != "" {
				status = strings.TrimSpace(extra.Error)
			}
			interval = extra.Interval
		}

		switch status {
		case "authorization_pending", "slow_down":
			return &OAuth2DevicePollResult{Status: status, Interval: interval}, nil
		case "access_denied", "expired_token":
			return &OAuth2DevicePollResult{Status: status}, nil
		}
	}
	return nil, err
}

// PanelSystemInfo contains public panel metadata from GET /api/system/settings.
type PanelSystemInfo struct {
	AppName    string
	AppURL     string
	AppVersion string
	CoreVersion string
	Hostname   string
}

// GetSystemSettings loads public panel settings from GET /api/system/settings.
func (api *PanelAPI) GetSystemSettings(ctx context.Context) (*PanelSystemInfo, error) {
	var data struct {
		Settings map[string]string `json:"settings"`
		Core     struct {
			Version  string `json:"version"`
			Hostname string `json:"hostname"`
		} `json:"core"`
	}
	if err := api.getJSON(ctx, "/api/system/settings", &data); err != nil {
		return nil, err
	}

	info := &PanelSystemInfo{
		AppName:     strings.TrimSpace(data.Settings["app_name"]),
		AppURL:      strings.TrimSpace(data.Settings["app_url"]),
		AppVersion:  strings.TrimSpace(data.Settings["app_version"]),
		CoreVersion: strings.TrimSpace(data.Core.Version),
		Hostname:    strings.TrimSpace(data.Core.Hostname),
	}
	if info.AppName == "" {
		info.AppName = "FeatherPanel"
	}
	if info.AppURL == "" {
		info.AppURL = api.BaseURL
	}
	return info, nil
}

// DeleteAPIClient removes an API key via DELETE /api/user/api-clients/{id}.
func (api *PanelAPI) DeleteAPIClient(ctx context.Context, id int) error {
	if id <= 0 {
		return errors.New("panel: invalid API client id")
	}
	return api.requestJSON(ctx, http.MethodDelete, fmt.Sprintf("/api/user/api-clients/%d", id), nil, nil)
}

// ListGameLocations returns game locations from GET /api/admin/locations.
func (api *PanelAPI) ListGameLocations(ctx context.Context) ([]PanelLocation, error) {
	values := url.Values{}
	values.Set("page", "1")
	values.Set("limit", "100")
	values.Set("type", "game")

	var data struct {
		Locations []PanelLocation `json:"locations"`
	}
	if err := api.getJSON(ctx, "/api/admin/locations?"+values.Encode(), &data); err != nil {
		return nil, err
	}
	return data.Locations, nil
}

// CreateLocation registers a game location via PUT /api/admin/locations.
func (api *PanelAPI) CreateLocation(ctx context.Context, req CreatePanelLocationRequest) (*PanelLocation, error) {
	if strings.TrimSpace(req.Type) == "" {
		req.Type = "game"
	}

	var data struct {
		Location PanelLocation `json:"location"`
	}
	if err := api.putJSON(ctx, "/api/admin/locations", req, &data); err != nil {
		return nil, err
	}
	if data.Location.ID == 0 {
		return nil, errors.New("panel: location create response did not include a location id")
	}
	return &data.Location, nil
}

// CreateNode registers a new node via PUT /api/admin/nodes.
func (api *PanelAPI) CreateNode(ctx context.Context, req CreatePanelNodeRequest) (*PanelNode, error) {
	applyCreatePanelNodeDefaults(&req)

	var data struct {
		Node PanelNode `json:"node"`
	}
	if err := api.putJSON(ctx, "/api/admin/nodes", req, &data); err != nil {
		return nil, err
	}
	if data.Node.ID == 0 {
		return nil, errors.New("panel: node create response did not include a node id")
	}
	return &data.Node, nil
}

// GetNodeJoinData fetches base64 join-data from GET /api/admin/nodes/{id}/setup-command.
func (api *PanelAPI) GetNodeJoinData(ctx context.Context, nodeID int) (string, error) {
	var data struct {
		JoinData string `json:"join_data"`
		PanelURL string `json:"panel_url"`
	}
	if err := api.getJSON(ctx, fmt.Sprintf("/api/admin/nodes/%d/setup-command", nodeID), &data); err != nil {
		return "", err
	}
	joinData := strings.TrimSpace(data.JoinData)
	if joinData == "" {
		return "", errors.New("panel: setup command did not include join_data")
	}
	return joinData, nil
}

func (api *PanelAPI) getJSON(ctx context.Context, path string, dest any) error {
	return api.requestJSON(ctx, http.MethodGet, path, nil, dest)
}

func (api *PanelAPI) putJSON(ctx context.Context, path string, payload any, dest any) error {
	return api.requestJSON(ctx, http.MethodPut, path, payload, dest)
}

func (api *PanelAPI) requestJSON(ctx context.Context, method, path string, payload any, dest any) error {
	return requestPanelJSON(ctx, api.HTTPClient, method, api.BaseURL+path, payload, api.APIKey, dest)
}

func requestPanelJSON(ctx context.Context, client *http.Client, method, target string, payload any, apiKey string, dest any) error {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if client == nil {
		client = newPanelHTTPClient(false)
	}

	res, err := client.Do(req)
	if err != nil {
		return errors.Wrapf(err, "panel: %s %s failed", method, target)
	}
	defer res.Body.Close()

	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return errors.Wrap(err, "panel: failed to read response body")
	}

	var envelope panelEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return errors.Wrapf(err, "panel: invalid JSON response from %s", target)
	}
	if !envelope.Success {
		return panelAPIError(envelope, fmt.Sprintf("panel: %s %s failed", method, target))
	}
	if dest == nil {
		return nil
	}
	if err := json.Unmarshal(envelope.Data, dest); err != nil {
		return errors.Wrapf(err, "panel: invalid data payload from %s", target)
	}
	return nil
}

func applyCreatePanelNodeDefaults(req *CreatePanelNodeRequest) {
	if strings.TrimSpace(req.DaemonType) == "" {
		req.DaemonType = "featherwings"
	}
	if strings.TrimSpace(req.Scheme) == "" {
		req.Scheme = "https"
	}
	if strings.TrimSpace(req.DaemonBase) == "" {
		req.DaemonBase = "/var/lib/featherpanel/volumes"
	}
	if req.DaemonListen == 0 {
		req.DaemonListen = 8443
	}
	if req.DaemonSFTP == 0 {
		req.DaemonSFTP = 2022
	}
	if req.FastDLPort == 0 {
		req.FastDLPort = 80
	}
	if req.UploadSize == 0 {
		req.UploadSize = 100
	}
}

// PanelAPIError is an API-level error returned by the panel envelope.
type PanelAPIError struct {
	Message string
	Code    string
	Data    json.RawMessage
}

func (e *PanelAPIError) Error() string {
	if strings.TrimSpace(e.Code) != "" {
		return fmt.Sprintf("%s (%s)", e.Message, e.Code)
	}
	return e.Message
}

func panelAPIError(envelope panelEnvelope, fallback string) error {
	message := strings.TrimSpace(envelope.ErrorMessage)
	if message == "" {
		message = strings.TrimSpace(envelope.Message)
	}
	if message == "" {
		message = fallback
	}
	return &PanelAPIError{
		Message: message,
		Code:    strings.TrimSpace(string(envelope.ErrorCode)),
		Data:    envelope.Data,
	}
}
