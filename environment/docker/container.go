package docker

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	dockerImage "github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/mount"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/internal/featherproxy"
	"github.com/mythicalltd/featherwings/system"
)

var ErrNotAttached = errors.Sentinel("not attached to instance")

// A custom console writer that allows us to keep a function blocked until the
// given stream is properly closed. This does nothing special, only exists to
// make a noop io.Writer.
type noopWriter struct{}

var _ io.Writer = noopWriter{}

// Implement the required Write function to satisfy the io.Writer interface.
func (nw noopWriter) Write(b []byte) (int, error) {
	return len(b), nil
}

// Attach attaches to the docker container itself and ensures that we can pipe
// data in and out of the process stream. This should always be called before
// you have started the container, but after you've ensured it exists.
//
// Calling this function will poll resources for the container in the background
// until the container is stopped. The context provided to this function is used
// for the purposes of attaching to the container, a second context is created
// within the function for managing polling.
func (e *Environment) Attach(ctx context.Context) error {
	return e.attach(ctx, e.client.ContainerAttach)
}

// attach does the work of Attach; open asks Docker for the stream.
func (e *Environment) attach(ctx context.Context, open func(context.Context, string, container.AttachOptions) (types.HijackedResponse, error)) error {
	if e.IsAttached() {
		return nil
	}

	opts := container.AttachOptions{
		Stdin:  true,
		Stdout: true,
		Stderr: true,
		Stream: true,
	}

	// Set the stream again with the container.
	st, err := open(ctx, e.Id, opts)
	if err != nil {
		return errors.WrapIf(err, "environment/docker: error while attaching to container")
	}
	// Keep a local pointer so cleanup only affects THIS attach session. An older
	// attach goroutine must not clear a newer stream or force offline after a restart.
	stream := &st
	e.SetStream(stream)

	go func(stream *types.HijackedResponse) {
		// Don't use the context provided to the function, that'll cause the polling to
		// exit unexpectedly. We want a custom context for this, the one passed to the
		// function is to avoid a hang situation when trying to attach to a container.
		pollCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		defer stream.Close()
		defer func() {
			e.mu.Lock()
			ownsStream := e.stream == stream
			if ownsStream {
				e.stream = nil
			}
			e.mu.Unlock()

			// A superseded attach must not flip state to offline — the new session owns that.
			if !ownsStream {
				return
			}

			// Stream ended. Only mark the server offline once Docker confirms the
			// container stopped or is gone; a container that keeps running is
			// attached to again, or terminated if that keeps failing.
			if e.reattach() {
				return
			}
			e.SetState(environment.ProcessOfflineState)
		}()

		// Single entry point for the stats poller so a later EnsureResourcePolling
		// (runtime reconcile) cannot start a second loop for the same container.
		e.EnsureResourcePolling(pollCtx)

		if err := system.ScanReader(stream.Reader, func(v []byte) {
			e.logCallbackMx.Lock()
			defer e.logCallbackMx.Unlock()
			e.logCallback(v)
		}); err != nil && err != io.EOF {
			log.WithField("error", err).WithField("container_id", e.Id).Warn("error processing scanner line in console output")
			return
		}
	}(stream)

	return nil
}

// containerAttachOrGiveUp is ContainerAttach, but stops waiting when ctx ends.
// Docker's client only uses the context to connect, not while it waits for the
// answer. It is only meant for a start, which must not hang with the power lock
// held: for a container that already runs, a late answer brings its console back.
func (e *Environment) containerAttachOrGiveUp(ctx context.Context, id string, opts container.AttachOptions) (types.HijackedResponse, error) {
	var st types.HijackedResponse
	var err error
	done := make(chan struct{})
	go func() {
		st, err = e.client.ContainerAttach(ctx, id, opts)
		close(done)
	}()
	select {
	case <-done:
		return st, err
	case <-ctx.Done():
		// Close the stream if Docker still answers.
		go func() {
			<-done
			if err == nil {
				st.Close()
			}
		}()
		return types.HijackedResponse{}, ctx.Err()
	}
}

// maxAttachFailuresPerWindow is how many times attaching to a container that
// Docker confirms is running may fail within reattachWindow before the
// container is terminated. A container whose stream is lost but that can be
// attached to again is never terminated for it; frequent losses only slow
// down how fast it is attached to again.
const (
	maxAttachFailuresPerWindow = 3
	reattachWindow             = 5 * time.Minute
	// maxDropsBeforeSlowdown is how many lost streams within reattachWindow
	// are attached to again straight away.
	maxDropsBeforeSlowdown = 3
)

// reattachInspectDelay is the first wait between two attempts to reach Docker
// and reattachMaxDelay the longest one. reattachWaitLimit bounds how long
// Wings waits for Docker to answer before it stops waiting; the container is
// not terminated in that case.
var (
	reattachInspectDelay = time.Second
	reattachMaxDelay     = 30 * time.Second
	reattachWaitLimit    = 10 * time.Minute
)

// reattach is called when the attached stream of a session ends. It returns
// false when Docker reports the container stopped or gone, so the caller marks
// the server offline, and true when the stream was taken care of here.
//
//   - While Docker does not answer (for example while dockerd restarts with
//     live-restore), Wings keeps asking with a backoff and never terminates
//     the container. If Docker still doesn't answer after reattachWaitLimit,
//     the server is marked offline without a crash being detected; the
//     runtime reconciliation attaches to the container again once Docker
//     reports it running.
//   - A running container is attached to again.
//   - The container is only terminated when Docker confirms it is running and
//     attaching to it failed maxAttachFailuresPerWindow times within
//     reattachWindow, since it would otherwise run without console, stats or
//     disk limit.
//
// Waiting stops, leaving the state alone, as soon as another attach session
// takes over or the server's state is changed elsewhere, for example by a
// power action or the server being deleted.
func (e *Environment) reattach() bool {
	ctx, cancel := context.WithTimeout(context.Background(), reattachWaitLimit)
	defer cancel()

	startState := e.State()
	takenOver := func() bool {
		return e.IsAttached() || e.State() != startState
	}

	delay := reattachInspectDelay
	wait := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}
		delay = min(delay*2, reattachMaxDelay)
		return true
	}

	drops := e.recordStreamDrop()
	if drops > maxDropsBeforeSlowdown {
		// The stream keeps getting lost; don't hammer Docker with attaches.
		delay = min(reattachInspectDelay*time.Duration(1<<min(drops-maxDropsBeforeSlowdown, 5)), reattachMaxDelay)
		if !wait() {
			return e.stopWaiting(takenOver)
		}
	}

	for {
		if takenOver() {
			return true
		}
		running, err := e.inspectRunning(ctx)
		switch {
		case client.IsErrNotFound(err):
			return false
		case err != nil:
			e.log().WithField("error", err).Warn("attach stream closed and Docker is not answering; waiting for it before deciding anything")
			if !wait() {
				return e.stopWaiting(takenOver)
			}
			continue
		case !running:
			return false
		}

		e.log().Warn("attach stream closed while container is still running; attempting re-attach")
		actx, acancel := context.WithTimeout(ctx, DefaultDockerOpTimeout)
		aerr := e.Attach(actx)
		acancel()
		if aerr == nil {
			return true
		}

		// Only a failure Docker confirms right away, by reporting the container
		// as still running, counts towards terminating it. When Docker can't
		// be reached the attach is simply tried again once it answers.
		running, err = e.inspectRunning(ctx)
		switch {
		case client.IsErrNotFound(err):
			return false
		case err == nil && !running:
			return false
		case err == nil && running:
			if e.recordAttachFailure() >= maxAttachFailuresPerWindow {
				e.log().WithField("error", aerr).Error("unable to attach to running container, terminating it")
				if e.terminateUnmanaged(ctx) {
					return false
				}
				return e.stopWaiting(takenOver)
			}
			e.log().WithField("error", aerr).Error("failed to re-attach after unexpected stream close, retrying")
		default:
			e.log().WithField("error", aerr).Warn("failed to re-attach while Docker is not answering, retrying")
		}
		if !wait() {
			return e.stopWaiting(takenOver)
		}
	}
}

// stopWaiting is used when reattach stops waiting for Docker. Unless another
// session took over, the server is marked offline through stopping, so it is
// not treated as a crash, and the container is left alone.
func (e *Environment) stopWaiting(takenOver func() bool) bool {
	if takenOver() {
		return true
	}
	e.log().Error("Docker did not answer in time after the attach stream closed; marking the server offline without terminating the container")
	e.SetState(environment.ProcessStoppingState)
	e.SetState(environment.ProcessOfflineState)
	return true
}

// inspectRunning reports whether Docker says the container is running.
func (e *Environment) inspectRunning(ctx context.Context) (bool, error) {
	ictx, icancel := context.WithTimeout(ctx, DefaultDockerOpTimeout)
	defer icancel()
	c, err := e.ContainerInspect(ictx)
	if err != nil {
		return false, err
	}
	return c.State != nil && c.State.Running, nil
}

// recordStreamDrop counts a lost stream and returns how many were lost within
// the current reattachWindow.
func (e *Environment) recordStreamDrop() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if time.Since(e.droppedAt) > reattachWindow {
		e.droppedAt = time.Now()
		e.droppedCount = 0
	}
	e.droppedCount++
	return e.droppedCount
}

// recordAttachFailure counts a confirmed failure to attach to the running
// container and returns how many happened within the current reattachWindow.
func (e *Environment) recordAttachFailure() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if time.Since(e.reattachedAt) > reattachWindow {
		e.reattachedAt = time.Now()
		e.reattachedCount = 0
	}
	e.reattachedCount++
	return e.reattachedCount
}

// terminateUnmanaged SIGKILLs a container that Docker reports running but that
// can't be attached to. A failed kill is retried with a backoff until ctx ends;
// it returns true once the container is known to be stopped or gone.
func (e *Environment) terminateUnmanaged(ctx context.Context) bool {
	backoff := reattachInspectDelay
	for attempt := 1; ; attempt++ {
		tctx, tcancel := context.WithTimeout(ctx, time.Second*30)
		err := e.Terminate(tctx, "SIGKILL")
		tcancel()
		if err == nil {
			return true
		}
		e.log().WithField("error", err).WithField("attempt", attempt).Error("failed to terminate container that could not be attached to, retrying")
		select {
		case <-ctx.Done():
			return false
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, reattachMaxDelay)
	}
}

// InSituUpdate performs an in-place update of the Docker container's resource
// limits without actually making any changes to the operational state of the
// container. This allows memory, cpu, and IO limitations to be adjusted on the
// fly for individual instances.
func (e *Environment) InSituUpdate() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	defer cancel()

	c, err := e.ContainerInspect(ctx)
	if err != nil {
		// If the container doesn't exist for some reason there really isn't anything
		// we can do to fix that in this process (it doesn't make sense at least). In those
		// cases just return without doing anything since we still want to save the configuration
		// to the disk.
		//
		// We'll let a boot process make modifications to the container if needed at this point.
		if client.IsErrNotFound(err) {
			return nil
		}
		return errors.Wrap(err, "environment/docker: could not inspect container")
	}

	// The kernel rejects a CFS quota lower than the current burst, so remove the
	// burst before updating the limits and re-apply it afterwards.
	if c.State != nil {
		e.clearCpuBurst(c.ID, c.State.Pid)
	}

	// CPU pinning cannot be removed once it is applied to a container. The same is true
	// for removing memory limits, a container must be re-created.
	//
	// @see https://github.com/moby/moby/issues/41946
	if _, err := e.client.ContainerUpdate(ctx, e.Id, container.UpdateConfig{
		Resources: e.Configuration.Limits().AsContainerResources(),
	}); err != nil {
		return errors.Wrap(err, "environment/docker: could not update container")
	}

	e.applyCpuBurst(ctx)
	return nil
}

// Create creates a new container for the server using all the data that is
// currently available for it. If the container already exists it will be
// returned.
func (e *Environment) Create() error {
	// Bound inspect only — image pulls use their own timeout in ensureImageExists.
	inspectCtx, inspectCancel := context.WithTimeout(context.Background(), DefaultDockerOpTimeout)
	_, err := e.ContainerInspect(inspectCtx)
	inspectCancel()
	if err == nil {
		// If the container already exists don't hit the user with an error, just return
		// the current information about it which is what we would do when creating the
		// container anyways.
		return nil
	} else if !client.IsErrNotFound(err) {
		return errors.WrapIf(err, "environment/docker: failed to inspect container")
	}

	// Try to pull the requested image before creating the container.
	if err := e.ensureImageExists(e.meta.Image); err != nil {
		return errors.WithStackIf(err)
	}

	cfg := config.Get()
	a := e.Configuration.Allocations()
	evs := e.Configuration.EnvironmentVariables()

	// If port is 0 then we have a server with no allocation and this should stay 127.0.0.1 and not the docker network interface ip.
	if a.DefaultMapping.Port != 0 {
		for i, v := range evs {
			// Convert 127.0.0.1 to the featherpanel0 network interface if the environment is Docker
			// so that the server operates as expected.
			if v == "SERVER_IP=127.0.0.1" {
				evs[i] = "SERVER_IP=" + cfg.Docker.Network.Interface
			}
		}
	}

	// Merge user-provided labels with system labels
	confLabels := e.Configuration.Labels()
	labels := make(map[string]string, 2+len(confLabels))

	for key := range confLabels {
		labels[key] = confLabels[key]
	}
	labels["Service"] = "FeatherPanel"
	labels["ContainerType"] = "server_process"

	conf := &container.Config{
		Hostname:     e.Id,
		Domainname:   cfg.Docker.Domainname,
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		OpenStdin:    true,
		Tty:          true,
		ExposedPorts: a.Exposed(),
		Image:        strings.TrimPrefix(e.meta.Image, "~"),
		Env:          evs,
		Labels:       labels,
	}

	// Set the user running the container properly depending on what mode we are operating in.
	if cfg.System.User.Rootless.Enabled {
		conf.User = fmt.Sprintf("%d:%d", cfg.System.User.Rootless.ContainerUID, cfg.System.User.Rootless.ContainerGID)
	} else {
		conf.User = strconv.Itoa(cfg.System.User.Uid) + ":" + strconv.Itoa(cfg.System.User.Gid)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute*2)
	defer cancel()

	networkMode := container.NetworkMode(cfg.Docker.Network.Mode)
	if a.ForceOutgoingIP {
		// We can't use ForceOutgoingIP if we made a server with no allocation
		if a.DefaultMapping.Port != 0 {
			enableIPv6 := false
			e.log().Debug("environment/docker: forcing outgoing IP address")
			networkName := "ip-" + strings.ReplaceAll(strings.ReplaceAll(a.DefaultMapping.Ip, ".", "-"), ":", "-")
			networkMode = container.NetworkMode(networkName)

			if _, err := e.client.NetworkInspect(ctx, networkName, network.InspectOptions{}); err != nil {
				if !client.IsErrNotFound(err) {
					return err
				}

				if _, err := e.client.NetworkCreate(ctx, networkName, network.CreateOptions{
					Driver:     "bridge",
					EnableIPv6: &enableIPv6,
					Internal:   false,
					Attachable: false,
					Ingress:    false,
					ConfigOnly: false,
					Options: map[string]string{
						"encryption": "false",
						"com.docker.network.bridge.default_bridge": "false",
						"com.docker.network.host_ipv4":             a.DefaultMapping.Ip,
					},
				}); err != nil {
					return err
				}
			}
		} else {
			e.log().Warn("environment/docker: Cannot force outgoing IP - server has no allocation")
		}
	}

	// Only set DNS when at least one server is configured. When nil/empty, Docker uses
	// its embedded resolver (127.0.0.11) which forwards to the host's resolvers, avoiding
	// UnknownHostException when custom DNS IPs (e.g. 1.1.1.1) are unreachable from the bridge.
	var dns []string
	if len(cfg.Docker.Network.Dns) > 0 {
		dns = cfg.Docker.Network.Dns
	}

	// Private networks from the FeatherProxy agent: their FEATHERPROXY_*
	// variables and the internal resolver are set here, and the container is
	// attached to the networks once it exists.
	privateNetworks, err := e.privateNetworks(ctx)
	if err != nil {
		return err
	}
	if privateNetworks != nil {
		conf.Env = featherproxy.MergeEnv(conf.Env, privateNetworks.Env)
		dns = featherproxy.MergeDNS(privateNetworks.DNS, dns)
	}

	hostConf := &container.HostConfig{
		PortBindings: a.DockerBindings(),

		// Configure the mounts for this container. First mount the server data directory
		// into the container as an r/w bind.
		Mounts: e.convertMounts(),

		// Configure the /tmp folder mapping in containers. This is necessary for some
		// games that need to make use of it for downloads and other installation processes.
		Tmpfs: map[string]string{
			"/tmp": "rw,exec,nosuid,size=" + strconv.Itoa(int(cfg.Docker.TmpfsSize)) + "M",
		},

		// Define resource limits for the container based on the data passed through
		// from the Panel.
		// Host devices passed through by the Panel are only set when the
		// container is created; Docker cannot change them on a running one.
		Resources: e.createResources(),

		DNS: dns,

		// Configure logging for the container to make it easier on the Daemon to grab
		// the server output. Ensure that we don't use too much space on the host machine
		// since we only need it for the last few hundred lines of output and don't care
		// about anything else in it.
		LogConfig: cfg.Docker.ContainerLogConfig(),

		SecurityOpt:    []string{"no-new-privileges"},
		ReadonlyRootfs: true,
		CapDrop: []string{
			"setpcap", "mknod", "audit_write", "net_raw", "dac_override",
			"fowner", "fsetid", "net_bind_service", "sys_chroot", "setfcap",
			"sys_ptrace",
		},
		NetworkMode: networkMode,
		UsernsMode:  container.UsernsMode(cfg.Docker.UsernsMode),
	}

	var netConf *network.NetworkingConfig = nil // In case when no networking config is needed set nil
	var serverNetConfig = cfg.Docker.Network
	if serverNetConfig.Driver == "macvlan" { // Generate networking config for macvlan driver
		var defaultMapping = a.DefaultMapping
		e.log().Debug("Set macvlan " + serverNetConfig.Name + " IP to " + defaultMapping.Ip)
		netConf = &network.NetworkingConfig{
			EndpointsConfig: map[string]*network.EndpointSettings{
				serverNetConfig.Name: { // Get network name from wings config
					IPAMConfig: &network.EndpointIPAMConfig{
						IPv4Address: defaultMapping.Ip,
					},
					IPAddress: defaultMapping.Ip, // Use default mapping ip address (wings support only one network per server)
					Gateway:   serverNetConfig.Interfaces.V4.Gateway,
				},
			},
		}
	}
	// Pass the networking configuration or nil if none required
	if _, err := e.client.ContainerCreate(ctx, conf, hostConf, netConf, nil, e.Id); err != nil {
		return errors.Wrap(err, "environment/docker: failed to create container")
	}

	if privateNetworks != nil {
		if err := e.attachPrivateNetworks(ctx); err != nil {
			return err
		}
	}

	return nil
}

// privateNetworks asks the FeatherProxy agent which private networks the
// server belongs to. It returns nil when the integration is off, the server
// has none, or the agent cannot be reached and is not required.
func (e *Environment) privateNetworks(ctx context.Context) (*featherproxy.ServerInfo, error) {
	cfg := config.Get().FeatherProxy
	if !cfg.Enabled {
		return nil, nil
	}
	client, err := featherproxy.FromConfig(cfg)
	if err == nil {
		var info *featherproxy.ServerInfo
		info, err = client.Server(ctx, e.Id)
		if err == nil {
			if len(info.Networks) == 0 {
				return nil, nil
			}
			return info, nil
		}
	}
	if cfg.Required {
		return nil, errors.WrapIf(err, "environment/docker: could not get private networks from FeatherProxy")
	}
	e.log().WithField("error", err).Warn("environment/docker: FeatherProxy unavailable, starting without private networks")
	return nil, nil
}

// attachPrivateNetworks has the agent connect the new container to its
// private networks before it starts.
func (e *Environment) attachPrivateNetworks(ctx context.Context) error {
	cfg := config.Get().FeatherProxy
	client, err := featherproxy.FromConfig(cfg)
	if err == nil {
		err = client.Attach(ctx, e.Id)
	}
	if err == nil {
		return nil
	}
	if cfg.Required {
		return errors.WrapIf(err, "environment/docker: could not attach private networks")
	}
	e.log().WithField("error", err).Warn("environment/docker: could not attach private networks, the agent will retry")
	return nil
}

// Destroy will remove the Docker container from the server. If the container
// is currently running it will be forcibly stopped by Docker.
func (e *Environment) Destroy() error {
	// We set it to stopping than offline to prevent crash detection from being triggered.
	e.SetState(environment.ProcessStoppingState)

	ctx, cancel := context.WithTimeout(context.Background(), DefaultDockerOpTimeout)
	defer cancel()
	err := e.client.ContainerRemove(ctx, e.Id, container.RemoveOptions{
		RemoveVolumes: true,
		RemoveLinks:   false,
		Force:         true,
	})
	if err == nil || client.IsErrNotFound(err) {
		// A replacement container needs its own attachment even if the old reader has not exited.
		e.mu.Lock()
		stream := e.stream
		e.stream = nil
		e.mu.Unlock()
		if stream != nil {
			stream.Close()
		}
	}

	e.SetState(environment.ProcessOfflineState)

	// Don't trigger a destroy failure if we try to delete a container that does not
	// exist on the system. We're just a step ahead of ourselves in that case.
	//
	// @see https://github.com/pterodactyl/panel/issues/2001
	if err != nil && client.IsErrNotFound(err) {
		return nil
	}

	return err
}

// SendCommand sends the specified command to the stdin of the running container
// instance. There is no confirmation that this data is sent successfully, only
// that it gets pushed into the stdin.
// commandWriteTimeout is the amount of time allowed for a command to be written
// to the container before giving up.
var commandWriteTimeout = time.Second * 10

func (e *Environment) SendCommand(c string) error {
	// Commands may not contain control characters, other than tabs.
	if strings.ContainsFunc(c, func(r rune) bool {
		return (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f
	}) {
		return errors.New("environment/docker: command contains control characters")
	}

	e.mu.RLock()
	stream := e.stream
	stop := e.meta.Stop
	e.mu.RUnlock()
	if stream == nil {
		return errors.Wrap(ErrNotAttached, "environment/docker: cannot send command to container")
	}

	// If the command being processed is the same as the process stop command then we
	// want to mark the server as entering the stopping state otherwise the process will
	// stop and Wings will think it has crashed and attempt to restart it.
	if stop.Type == "command" && c == stop.Value {
		e.SetState(environment.ProcessStoppingState)
	}

	// The process may never read its input, so don't wait forever for there to be
	// room for the command.
	_ = stream.Conn.SetWriteDeadline(time.Now().Add(commandWriteTimeout))
	_, err := stream.Conn.Write([]byte(c + "\n"))

	return errors.Wrap(err, "environment/docker: could not write to container stream")
}

// Readlog reads the log file for the server. This does not care if the server
// is running or not, it will simply try to read the last X bytes of the file
// and return them.
func (e *Environment) Readlog(lines int) ([]string, error) {
	r, err := e.client.ContainerLogs(context.Background(), e.Id, container.LogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Tail:       strconv.Itoa(lines),
	})
	if err != nil {
		return nil, errors.WithStack(err)
	}
	defer r.Close()

	var out []string
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		out = append(out, scanner.Text())
	}

	return out, nil
}

// Pulls the image from Docker. If there is an error while pulling the image
// from the source but the image already exists locally, we will report that
// error to the logger but continue with the process.
//
// The reasoning behind this is that Quay has had some serious outages as of
// late, and we don't need to block all the servers from booting just because
// of that. I'd imagine in a lot of cases an outage shouldn't affect users too
// badly. It'll at least keep existing servers working correctly if anything.
func (e *Environment) ensureImageExists(image string) error {
	e.Events().Publish(environment.DockerImagePullStarted, "")
	defer e.Events().Publish(environment.DockerImagePullCompleted, "")

	// Images prefixed with a ~ are local images that we do not need to try and pull.
	if strings.HasPrefix(image, "~") {
		return nil
	}

	// Give it up to 15 minutes to pull the image. I think this should cover 99.8% of cases where an
	// image pull might fail. I can't imagine it will ever take more than 15 minutes to fully pull
	// an image. Let me know when I am inevitably wrong here...
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute*15)
	defer cancel()

	// Get a registry auth configuration from the config.
	registry, registryAuth := config.Get().Docker.RegistryCredentialsForImage(image)
	if registryAuth != nil {
		log.WithField("registry", registry).Debug("using authentication for registry")
	}

	// Get the ImagePullOptions.
	imagePullOptions := dockerImage.PullOptions{All: false, Platform: runtime.GOOS + "/" + runtime.GOARCH}
	if registryAuth != nil {
		b64, err := registryAuth.Base64()
		if err != nil {
			log.WithError(err).Error("failed to get registry auth credentials")
		}

		// b64 is a string so if there is an error it will just be empty, not nil.
		imagePullOptions.RegistryAuth = b64
	}

	// fallbackToLocal is used when the pull fails, either when it is requested or
	// part way through the stream. If the image already exists locally the error
	// is logged and the local image is used.
	// fallbackToLocal is used when the pull fails, either when it is requested or
	// part way through the stream. If the image already exists locally the error
	// is logged and the local image is used. The image is looked up by reference,
	// so equivalent forms such as "alpine:latest" and
	// "docker.io/library/alpine:latest" both match.
	fallbackToLocal := func(pullErr error) error {
		if _, ierr := e.client.ImageInspect(ctx, image); ierr != nil {
			if !client.IsErrNotFound(ierr) {
				return errors.Wrap(ierr, "environment/docker: failed to inspect local image")
			}
			return errors.Wrapf(pullErr, "environment/docker: failed to pull \"%s\" image for server", image)
		}

		log.WithFields(log.Fields{
			"image":        image,
			"container_id": e.Id,
			"err":          pullErr.Error(),
		}).Warn("unable to pull requested image from remote source, however the image exists locally")
		return nil
	}

	out, err := e.client.ImagePull(ctx, image, imagePullOptions)
	if err != nil {
		return fallbackToLocal(err)
	}
	defer out.Close()

	log.WithField("image", image).Debug("pulling docker image... this could take a bit of time")

	// This blocks until the image is done being pulled, which is what we need.
	if err := ReadImagePull(out, func(status string) {
		e.Events().Publish(environment.DockerImagePullStatus, status)
	}); err != nil {
		if IsImagePullStreamError(err) {
			return fallbackToLocal(err)
		}
		return err
	}

	log.WithField("image", image).Debug("completed docker image pull")

	return nil
}

// imagePullMessage is a single message of the JSON stream Docker returns for
// an image pull.
type imagePullMessage struct {
	ID             string `json:"id"`
	Status         string `json:"status"`
	Progress       string `json:"progress"`
	ProgressDetail *struct {
		Current int64  `json:"current"`
		Total   int64  `json:"total"`
		Units   string `json:"units"`
	} `json:"progressDetail"`
	Error       string `json:"error"`
	ErrorDetail *struct {
		Message string `json:"message"`
	} `json:"errorDetail"`
}

// imagePullStreamError is an error Docker reported inside the pull stream,
// after the pull request itself was accepted, such as a missing manifest, a
// registry rate limit or a failed layer download.
type imagePullStreamError struct {
	message string
}

func (e *imagePullStreamError) Error() string {
	return e.message
}

// IsImagePullStreamError reports whether err is a failure Docker reported in
// the stream of an image pull, as returned by ReadImagePull.
func IsImagePullStreamError(err error) bool {
	var streamErr *imagePullStreamError
	return errors.As(err, &streamErr)
}

// ReadImagePull reads the JSON stream returned by an image pull until it ends,
// passing a status line for each progress message to publish. Docker answers a
// pull with 200 and reports failures as a message in the stream, so those are
// returned as an *imagePullStreamError.
func ReadImagePull(r io.Reader, publish func(string)) error {
	decoder := json.NewDecoder(r)
	for {
		var msg imagePullMessage
		if err := decoder.Decode(&msg); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return errors.Wrap(err, "environment/docker: failed to read image pull progress")
		}

		if msg.ErrorDetail != nil && msg.ErrorDetail.Message != "" {
			return &imagePullStreamError{message: msg.ErrorDetail.Message}
		}
		if msg.Error != "" {
			return &imagePullStreamError{message: msg.Error}
		}
		if msg.ErrorDetail != nil {
			return &imagePullStreamError{message: "image pull failed without an error message"}
		}

		progress := msg.Progress
		if p := msg.ProgressDetail; p != nil && (p.Current > 0 || p.Total > 0) {
			progress = formatPullProgress(p.Current, p.Total, p.Units)
		}

		parts := make([]string, 0, 3)
		for _, part := range []string{msg.ID, msg.Status, progress} {
			if part = strings.TrimSpace(part); part != "" {
				parts = append(parts, part)
			}
		}
		if len(parts) > 0 {
			publish(strings.Join(parts, " "))
		}
	}
}

// formatPullProgress formats the progress of a single layer of an image pull,
// such as "[=========>          ] 45% (20.3 MiB/45.0 MiB)".
func formatPullProgress(current, total int64, units string) string {
	const width = 20

	if current < 0 {
		current = 0
	}
	if units == "s" {
		return fmt.Sprintf("%ds elapsed", current)
	}
	if units != "" && units != "bytes" {
		return fmt.Sprintf("%d %s", current, units)
	}
	if total <= 0 {
		if current > 0 {
			return formatPullBytes(current)
		}
		return ""
	}
	if current > total {
		current = total
	}

	ratio := float64(current) / float64(total)
	filled := int(ratio * width)
	bar := strings.Repeat("=", filled)
	if filled < width {
		bar += ">" + strings.Repeat(" ", width-filled-1)
	}
	return fmt.Sprintf("[%s] %d%% (%s/%s)", bar, int(ratio*100), formatPullBytes(current), formatPullBytes(total))
}

// formatPullBytes formats a byte count using binary units.
func formatPullBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 5; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// createResources returns the resources for a new container: the limits and
// any host devices.
func (e *Environment) createResources() container.Resources {
	r := e.Configuration.Limits().AsContainerResources()
	r.Devices = ConvertDevices(e.Configuration.Devices())
	return r
}

// ConvertDevices maps devices to Docker device mappings. Devices that are not
// valid are left out, so a bad entry can never reach Docker.
func ConvertDevices(devices []environment.Device) []container.DeviceMapping {
	clean, _ := environment.SanitizeDevices(devices)
	if len(clean) == 0 {
		return nil
	}
	out := make([]container.DeviceMapping, 0, len(clean))
	for _, d := range clean {
		out = append(out, container.DeviceMapping{
			PathOnHost:        d.HostPath,
			PathInContainer:   d.ContainerPath,
			CgroupPermissions: d.Permissions,
		})
	}
	return out
}

func (e *Environment) convertMounts() []mount.Mount {
	mounts := e.Configuration.Mounts()
	out := make([]mount.Mount, len(mounts))
	for i, m := range mounts {
		out[i] = mount.Mount{
			Type:     mount.TypeBind,
			Source:   m.Source,
			Target:   m.Target,
			ReadOnly: m.ReadOnly,
		}
	}
	return out
}
