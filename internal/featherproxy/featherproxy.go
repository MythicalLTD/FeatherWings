// Package featherproxy talks to the FeatherProxy agent running on this node.
// The agent owns the private networks between nodes; Wings asks it which
// networks a server belongs to, attaches the server's container when it is
// created and detaches it when the server is deleted.
package featherproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"emperror.dev/errors"
	"gopkg.in/yaml.v3"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/system"
)

func init() {
	// Reported in /api/system so the Panel only offers private networks on
	// nodes whose agent answers.
	system.RegisterFeature("private_networks", Available)
}

// ErrDisabled is returned when the integration is turned off.
const ErrDisabled = errors.Sentinel("featherproxy: integration is disabled")

// ServerNetwork is one private network a server belongs to on this node.
type ServerNetwork struct {
	Network  string `json:"network"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	Gateway  string `json:"gateway"`
	Docker   string `json:"docker_network"`
}

// ServerInfo is what the agent knows about a server.
type ServerInfo struct {
	ServerUUID string            `json:"server_uuid"`
	Networks   []ServerNetwork   `json:"networks"`
	Env        map[string]string `json:"env"`
	DNS        []string          `json:"dns"`
}

// System is the agent's description of itself.
type System struct {
	Version       string          `json:"version"`
	NodeID        string          `json:"node_id"`
	PublicKey     string          `json:"public_key"`
	ListenPort    int             `json:"listen_port"`
	WireGuardMode string          `json:"wireguard_mode"`
	Revision      uint64          `json:"revision"`
	Capabilities  map[string]bool `json:"capabilities"`
}

// Error is a response from the agent that was not successful.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("featherproxy: agent returned %d: %s", e.Status, e.Message)
}

// Client calls the agent's API.
type Client struct {
	base  *url.URL
	token string
	http  *http.Client
}

// New returns a client for the agent at base, authenticated with token.
func New(base, token string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.Errorf("featherproxy: invalid url %q", base)
	}
	if u.User != nil {
		return nil, errors.New("featherproxy: agent URL must not contain user information")
	}
	if u.Scheme == "http" {
		host := strings.Trim(strings.ToLower(u.Hostname()), "[]")
		ip := net.ParseIP(host)
		local := host == "localhost" || strings.HasSuffix(host, ".localhost") || (ip != nil && ip.IsLoopback())
		if !local {
			return nil, errors.New("featherproxy: HTTPS is required for non-loopback agent URLs")
		}
	}
	if token == "" {
		return nil, errors.New("featherproxy: no API token configured")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	httpClient := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 0 {
				return errors.New("featherproxy: redirect without an originating request")
			}
			if len(via) >= 10 {
				return errors.New("featherproxy: stopped after 10 redirects")
			}
			if req.URL.User != nil || !sameOrigin(via[0].URL, req.URL) {
				return errors.New("featherproxy: refusing redirect outside the configured agent origin")
			}
			return nil
		},
	}
	return &Client{base: u, token: token, http: httpClient}, nil
}

// sameOrigin compares the complete URL origin, including the effective port.
// A strict origin match prevents bearer credentials from crossing schemes,
// hosts, or ports during automatic redirects.
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil || !strings.EqualFold(a.Scheme, b.Scheme) || !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		if strings.EqualFold(u.Scheme, "http") {
			return "80"
		}
		return ""
	}
	return port(a) == port(b)
}

// FromConfig builds a client from the Wings configuration. It returns
// ErrDisabled when the integration is off.
func FromConfig(c config.FeatherProxyConfiguration) (*Client, error) {
	if !c.Enabled {
		return nil, ErrDisabled
	}
	token := c.Token
	if token == "" && c.ConfigFile != "" {
		t, err := readAgentToken(c.ConfigFile)
		if err != nil {
			return nil, err
		}
		token = t
	}
	return New(c.Url, token, time.Duration(c.Timeout)*time.Second)
}

// readAgentToken reads api.token from the agent's configuration file.
func readAgentToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", errors.Wrap(err, "featherproxy: could not read agent configuration")
	}
	var doc struct {
		API struct {
			Token string `yaml:"token"`
		} `yaml:"api"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return "", errors.Wrap(err, "featherproxy: could not parse agent configuration")
	}
	if doc.API.Token == "" {
		return "", errors.New("featherproxy: agent configuration has no api.token")
	}
	return doc.API.Token, nil
}

// Do sends a request to an API path such as "/api/v1/system" and returns the
// raw response. The caller closes the body.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body io.Reader) (*http.Response, error) {
	u := *c.base
	u.Path = c.base.Path + path
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, errors.Wrap(err, "featherproxy: request failed")
	}
	return res, nil
}

func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	res, err := c.Do(ctx, method, path, nil, body)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return errors.Wrap(err, "featherproxy: could not read response")
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = http.StatusText(res.StatusCode)
		}
		return &Error{Status: res.StatusCode, Message: e.Error}
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return errors.Wrap(json.Unmarshal(data, out), "featherproxy: invalid response")
}

// System returns the agent's version, node id, public key and capabilities.
func (c *Client) System(ctx context.Context) (*System, error) {
	var s System
	if err := c.call(ctx, http.MethodGet, "/api/v1/system", nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Server returns the private networks of a server on this node.
func (c *Client) Server(ctx context.Context, uuid string) (*ServerInfo, error) {
	var s ServerInfo
	if err := c.call(ctx, http.MethodGet, "/api/v1/servers/"+url.PathEscape(uuid), nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Attach connects the server's container to its private networks now.
func (c *Client) Attach(ctx context.Context, uuid string) error {
	return c.call(ctx, http.MethodPost, "/api/v1/servers/"+url.PathEscape(uuid)+"/attach", nil, nil)
}

// Detach disconnects the server's container from every private network.
func (c *Client) Detach(ctx context.Context, uuid string) error {
	return c.call(ctx, http.MethodDelete, "/api/v1/servers/"+url.PathEscape(uuid), nil, nil)
}

// Current builds a client from the current Wings configuration.
func Current() (*Client, error) {
	if !config.IsInitialized() { return nil, ErrDisabled }
	return FromConfig(config.Get().FeatherProxy)
}

// availability caches whether the agent answered recently, so the node's
// feature list does not call the agent on every request.
var availability struct {
	mu      sync.Mutex
	checked time.Time
	ok      bool
}

const availabilityTTL = 30 * time.Second

// Available reports whether the integration is enabled and the agent answers.
func Available() bool {
	c, err := Current()
	if err != nil {
		return false
	}
	availability.mu.Lock()
	defer availability.mu.Unlock()
	if time.Since(availability.checked) < availabilityTTL {
		return availability.ok
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s, err := c.System(ctx)
	availability.checked = time.Now()
	availability.ok = err == nil && s.Capabilities["private_networks"]
	return availability.ok
}

// resetAvailability forgets the cached result. Used by tests.
func resetAvailability() {
	availability.mu.Lock()
	availability.checked = time.Time{}
	availability.mu.Unlock()
}

// MergeEnv sets the variables in add on env, replacing any variable of the
// same name. New variables are appended in a stable order.
func MergeEnv(env []string, add map[string]string) []string {
	if len(add) == 0 {
		return env
	}
	out := make([]string, 0, len(env)+len(add))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if _, ok := add[name]; ok {
			continue
		}
		out = append(out, kv)
	}
	names := make([]string, 0, len(add))
	for k := range add {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		out = append(out, k+"="+add[k])
	}
	return out
}

// MergeDNS puts the agent's resolvers first, followed by the ones the node
// already uses, without duplicates.
func MergeDNS(agent, existing []string) []string {
	if len(agent) == 0 {
		return existing
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(agent)+len(existing))
	for _, list := range [][]string{agent, existing} {
		for _, d := range list {
			if d == "" || seen[d] {
				continue
			}
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}
