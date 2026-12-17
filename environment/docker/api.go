package docker

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"

	"emperror.dev/errors"
	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/versions"
	"github.com/docker/docker/client"
	"github.com/docker/docker/errdefs"
	"github.com/goccy/go-json"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/networkmanager"
)

var (
	o           sync.Once
	cli         cliSettings
	fastEnabled bool
)

type cliSettings struct {
	enabled bool
	proto   string
	host    string
	scheme  string
	version string
}

func configure(c *client.Client) {
	o.Do(func() {
		fastEnabled = config.Get().Docker.UsePerformantInspect

		r := reflect.ValueOf(c).Elem()
		cli.proto = r.FieldByName("proto").String()
		cli.host = r.FieldByName("addr").String()
		cli.scheme = r.FieldByName("scheme").String()
		cli.version = r.FieldByName("version").String()
	})
}

// ContainerInspect is a rough equivalent of Docker's client.ContainerInspect()
// but re-written to use a more performant JSON decoder. This is important since
// a large number of requests to this endpoint are spawned by Wings, and the
// standard "encoding/json" shows its performance woes badly even with single
// containers running.
func (e *Environment) ContainerInspect(ctx context.Context) (container.InspectResponse, error) {
	configure(e.client)

	// Support feature flagging of this functionality so that if something goes
	// wrong for now it is easy enough for people to switch back to the older method
	// of fetching stats.
	if !fastEnabled {
		return e.client.ContainerInspect(ctx, e.Id)
	}

	var st container.InspectResponse
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/containers/"+e.Id+"/json", nil)
	if err != nil {
		return st, errors.WithStack(err)
	}

	if cli.proto == "unix" || cli.proto == "npipe" {
		req.Host = "docker"
	}

	req.URL.Host = cli.host
	req.URL.Scheme = cli.scheme

	res, err := e.client.HTTPClient().Do(req)
	if err != nil {
		if res == nil {
			return st, errdefs.Unknown(err)
		}
		_ = res.Body.Close()
		return st, errdefs.FromStatusCode(err, res.StatusCode)
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return st, errors.Wrap(err, "failed to read response body from Docker")
	}
	if err := parseErrorFromResponse(res, body); err != nil {
		return st, errdefs.FromStatusCode(err, res.StatusCode)
	}
	if err := json.Unmarshal(body, &st); err != nil {
		return st, errors.WithStack(err)
	}
	return st, nil
}

// PublishedPortBindings returns the host bindings Docker currently publishes for this container.
// Unlike the requested Wings configuration, this reflects the effective runtime state.
func (e *Environment) PublishedPortBindings(ctx context.Context) ([]networkmanager.AllocationBinding, error) {
	inspectCtx, cancel := context.WithTimeout(ctx, DefaultDockerOpTimeout)
	defer cancel()
	ins, err := e.ContainerInspect(inspectCtx)
	if err != nil {
		if client.IsErrNotFound(err) { return nil, nil }
		return nil, err
	}
	if ins.State == nil || !ins.State.Running || ins.NetworkSettings == nil { return nil, nil }
	out := make([]networkmanager.AllocationBinding, 0)
	for port, bindings := range ins.NetworkSettings.Ports {
		protocol := networkmanager.Protocol(port.Proto())
		if protocol != networkmanager.ProtocolTCP && protocol != networkmanager.ProtocolUDP { continue }
		for _, binding := range bindings {
			hostPort, parseErr := strconv.Atoi(binding.HostPort)
			if parseErr != nil || hostPort < 1 || hostPort > 65535 { continue }
			address := binding.HostIP
			if address == "" { address = "0.0.0.0" }
			out = append(out, networkmanager.AllocationBinding{ServerID: e.Id, Address: address, Port: hostPort, Protocol: protocol})
		}
	}
	return out, nil
}

// parseErrorFromResponse is a re-implementation of Docker's
// client.checkResponseErr() function.
func parseErrorFromResponse(res *http.Response, body []byte) error {
	if res.StatusCode >= 200 && res.StatusCode < 400 {
		return nil
	}

	var ct string
	if res.Header != nil {
		ct = res.Header.Get("Content-Type")
	}

	var emsg string
	if (cli.version == "" || versions.GreaterThan(cli.version, "1.23")) && ct == "application/json" {
		var errResp types.ErrorResponse
		if err := json.Unmarshal(body, &errResp); err != nil {
			return errors.WithStack(err)
		}
		emsg = strings.TrimSpace(errResp.Message)
	} else {
		emsg = strings.TrimSpace(string(body))
	}

	return errors.Wrap(errors.New(emsg), "Error response from daemon")
}

// NetworkNamespacePath returns the path of the running container's network
// namespace, for tools that act inside it. Containers that share the host network
// return an error, so that nothing is ever applied to the host's interfaces.
func (e *Environment) NetworkNamespacePath(ctx context.Context) (string, error) {
	ins, err := e.ContainerInspect(ctx)
	if err != nil {
		return "", errors.Wrap(err, "environment: could not inspect container")
	}
	if ins.State == nil || !ins.State.Running {
		return "", errors.New("environment: container is not running")
	}
	if ins.HostConfig != nil && (ins.HostConfig.NetworkMode.IsHost() || ins.HostConfig.NetworkMode.IsNone() || ins.HostConfig.NetworkMode.IsContainer()) {
		return "", errors.New("environment: container does not have its own network namespace")
	}
	if ins.NetworkSettings == nil || ins.NetworkSettings.SandboxKey == "" {
		return "", errors.New("environment: container has no network namespace path")
	}
	return ins.NetworkSettings.SandboxKey, nil
}
