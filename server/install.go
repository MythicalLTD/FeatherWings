package server

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"text/template"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/docker/docker/api/types/container"
	dockerImage "github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/network"

	"github.com/docker/docker/api/types/mount"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/parsers/kernel"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/environment/docker"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/system"
)

// Install executes the installation stack for a server process. Bubbles any
// errors up to the calling function which should handle contacting the panel to
// notify it of the server state.
//
// Pass true as the first argument in order to execute a server sync before the
// process to ensure the latest information is used.
func (s *Server) Install() error {
	return s.install(false)
}

func (s *Server) install(reinstall bool) error {
	// Do not start an installation while the server is being installed,
	// transferred or restored. The Panel was already answered with a 202, so tell
	// it the install did not complete, but leave the environment state alone
	// since the other operation owns the server.
	if s.IsInProtectedState() {
		s.Log().Warn("refusing install: another installation, transfer or restore is already in progress")
		if serr := s.SyncInstallState(false, reinstall); serr != nil {
			s.Log().WithField("error", serr).Warn("failed to notify the Panel that the install was refused")
		}
		return ErrLifecycleBusy
	}

	var err error
	if !s.Config().SkipEggScripts {
		// Send the start event so the Panel can automatically update. We don't
		// send this unless the process is actually going to run, otherwise all
		// sorts of weird rapid UI behavior happens since there isn't an actual
		// install process being executed.
		s.Events().Publish(InstallStartedEvent, "")

		err = s.internalInstall()
	} else {
		s.Log().Info("server configured to skip running installation scripts for this egg, not executing process")
	}

	s.Log().WithField("was_successful", err == nil).Debug("notifying panel of server install state")
	if serr := s.SyncInstallState(err == nil, reinstall); serr != nil {
		l := s.Log().WithField("was_successful", err == nil)

		// If the request was successful but there was an error with this request,
		// attach the error to this log entry. Otherwise, ignore it in this log
		// since whatever is calling this function should handle the error and
		// will end up logging the same one.
		if err == nil {
			l.WithField("error", err)
		}

		l.Warn("failed to notify panel of server install state")
	}

	// Another installation, transfer or restore claimed the server first; it owns
	// the environment state and its completion events.
	if errors.Is(err, ErrLifecycleBusy) {
		return err
	}

	// Ensure that the server is marked as offline at this point, otherwise you
	// end up with a blank value which is a bit confusing.
	s.Environment.SetState(environment.ProcessOfflineState)

	// Push an event to the websocket, so we can auto-refresh the information in
	// the panel once the installation is completed.
	s.Events().Publish(InstallCompletedEvent, "")

	return errors.WithStackIf(err)
}

// Reinstall reinstalls a server's software by utilizing the installation script
// for the server egg. This does not touch any existing files for the server,
// other than what the script modifies.
func (s *Server) Reinstall() error {
	if s.Environment.State() != environment.ProcessOfflineState {
		s.Log().Debug("waiting for server instance to enter a stopped state")
		if err := s.Environment.WaitForStop(s.Context(), time.Second*10, true); err != nil {
			return errors.WrapIf(err, "install: failed to stop running environment")
		}
	}

	s.Log().Info("syncing server state with remote source before executing re-installation process")
	if err := s.Sync(); err != nil {
		return errors.WrapIf(err, "install: failed to sync server state with Panel")
	}

	return s.install(true)
}

// Internal installation function used to simplify reporting back to the Panel.
//
// A panic anywhere in the installation process is turned into an error, so the
// Panel is told the install failed and the Wings process keeps running. Install
// is always called from a background goroutine, where an unrecovered panic
// would take down the whole daemon.
func (s *Server) internalInstall() (err error) {
	defer func() {
		if r := recover(); r != nil {
			s.Log().WithField("panic", r).WithField("stack", string(debug.Stack())).Error("recovered from a panic during the installation process")
			err = errors.Errorf("install: installation process panicked: %v", r)
		}
	}()

	script, err := s.client.GetInstallationScript(s.Context(), s.ID())
	if err != nil {
		return err
	}
	p, err := NewInstallationProcess(s, &script)
	if err != nil {
		return err
	}

	s.Log().Info("beginning installation process for server")
	if err := p.Run(); err != nil {
		return err
	}

	s.Log().Info("completed installation process for server")
	return nil
}

type InstallationProcess struct {
	Server *Server
	Script *remote.InstallationScript
	client *client.Client
	// ctx is canceled when the installation is aborted through the API.
	ctx context.Context
}

// context returns the context for the installation, which is canceled when
// the server is deleted or the installation is aborted.
func (ip *InstallationProcess) context() context.Context {
	if ip.ctx != nil {
		return ip.ctx
	}
	return ip.Server.Context()
}

// NewInstallationProcess returns a new installation process struct that will be
// used to create containers and otherwise perform installation commands for a
// server.
func NewInstallationProcess(s *Server, script *remote.InstallationScript) (*InstallationProcess, error) {
	proc := &InstallationProcess{
		Script: script,
		Server: s,
	}

	if c, err := environment.Docker(); err != nil {
		return nil, err
	} else {
		proc.client = c
	}

	return proc, nil
}

// IsInstalling returns if the server is actively running the installation
// process by checking the status of the installer lock.
func (s *Server) IsInstalling() bool {
	return s.installing.Load()
}

func (s *Server) SetInstalling(state bool) {
	s.installing.Store(state)
	if state {
		s.Sftp().CancelAll()
	}
}

func (s *Server) IsTransferring() bool {
	return s.transferring.Load()
}

func (s *Server) SetTransferring(state bool) {
	s.transferring.Store(state)
	if state {
		s.Sftp().CancelAll()
	}
}

// startLifecycle marks the server as being in one of the mutually exclusive
// lifecycle states (installing, transferring or restoring) in a single step,
// returning false if any of them is already set. Each of these replaces the
// server's files, so only one of them may run at a time.
func (s *Server) startLifecycle(flag *system.AtomicBool) bool {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.installing.Load() || s.transferring.Load() || s.restoring.Load() {
		return false
	}
	flag.Store(true)
	s.Sftp().CancelAll()
	return true
}

// StartInstalling marks the server as installing, returning false if it is
// already installing, or if it is being transferred or restored.
func (s *Server) StartInstalling() bool {
	return s.startLifecycle(s.installing)
}

// StartTransferring marks the server as being transferred, returning false if
// it already is, or if it is being installed or restored.
func (s *Server) StartTransferring() bool {
	return s.startLifecycle(s.transferring)
}

// StartRestoring marks the server as restoring a backup, returning false if it
// already is, or if it is being installed or transferred.
func (s *Server) StartRestoring() bool {
	return s.startLifecycle(s.restoring)
}

func (s *Server) IsRestoring() bool {
	return s.restoring.Load()
}

func (s *Server) SetRestoring(state bool) {
	s.restoring.Store(state)
	if state {
		s.Sftp().CancelAll()
	}
}

func (s *Server) IsInProtectedState() bool {
	return s.IsInstalling() || s.IsTransferring() || s.IsRestoring()
}

// RemoveContainer removes the installation container for the server.
func (ip *InstallationProcess) RemoveContainer() error {
	// The server's context is canceled when it is deleted, and the container has to
	// be removed then too.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ip.Server.Context()), 30*time.Second)
	defer cancel()

	err := ip.client.ContainerRemove(ctx, ip.Server.ID()+"_installer", container.RemoveOptions{
		RemoveVolumes: true,
		Force:         true,
	})
	if err != nil && !client.IsErrNotFound(err) {
		return err
	}
	return nil
}

// Run runs the installation process, this is done as in a background thread.
// This will configure the required environment, and then spin up the
// installation container. Once the container finishes installing the results
// are stored in an installation log in the server's configuration directory.
func (ip *InstallationProcess) Run() error {
	ip.Server.Log().Debug("acquiring installation process lock")
	if !ip.Server.StartInstalling() {
		return ErrLifecycleBusy
	}
	// We now have an exclusive lock on this installation process. Ensure that whenever this
	// process is finished that the semaphore is released so that other processes and be executed
	// without encountering a wait timeout.
	defer func() {
		ip.Server.Log().Debug("releasing installation process lock")
		ip.Server.installing.Store(false)
	}()

	ctx, abort := ip.Server.aborts.startInstall(ip.Server.Context())
	ip.ctx = ctx
	aborted := func() bool { return ip.Server.aborts.installAborted(abort) }
	defer ip.Server.aborts.finishInstall(abort)

	if err := ip.BeforeExecute(); err != nil {
		if aborted() {
			_ = ip.RemoveContainer()
			ip.Server.Events().Publish(DaemonMessageEvent, "Installation process aborted.")
			return ErrInstallAborted
		}
		return err
	}

	cID, executeErr := ip.Execute()
	if aborted() {
		// Stop and remove the installer container right away; the files it
		// already wrote are left in place.
		executeErr = ErrInstallAborted
	}
	if cID == "" {
		_ = ip.RemoveContainer()
		return executeErr
	}

	// Ensure correct file ownership after installation since the install
	// container runs as root, leaving all files owned by root:root.
	if err := ip.Server.Filesystem().Chown("/"); err != nil {
		ip.Server.Log().WithField("error", err).Warn("failed to chown server root directory after installation")
	}

	// If this step fails, log a warning but don't exit out of the process. This is completely
	// internal to the daemon's functionality, and does not affect the status of the server itself.
	if err := ip.AfterExecute(cID); err != nil {
		ip.Server.Log().WithField("error", err).Warn("failed to complete after-execute step of installation process")
	}

	return executeErr
}

// Returns the location of the temporary data for the installation process.
func (ip *InstallationProcess) tempDir() string {
	return filepath.Join(config.Get().System.TmpDirectory, ip.Server.ID())
}

// Writes the installation script to a temporary file on the host machine so that it
// can be properly mounted into the installation container and then executed.
func (ip *InstallationProcess) writeScriptToDisk() error {
	// Make sure the temp directory root exists before trying to make a directory within it. The
	// os.TempDir call expects this base to exist, it won't create it for you.
	if err := os.MkdirAll(ip.tempDir(), 0o700); err != nil {
		return errors.WithMessage(err, "could not create temporary directory for install process")
	}
	f, err := os.OpenFile(filepath.Join(ip.tempDir(), "install.sh"), os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644) //nolint:gosec // read by the install container, which may not run as root
	if err != nil {
		return errors.WithMessage(err, "failed to write server installation script to disk before mount")
	}
	defer f.Close()
	if _, err := io.Copy(f, strings.NewReader(strings.ReplaceAll(ip.Script.Script, "\r\n", "\n"))); err != nil {
		return err
	}
	return nil
}

// Pulls the docker image to be used for the installation container.
func (ip *InstallationProcess) pullInstallationImage() error {
	// Get a registry auth configuration from the config.
	registry, registryAuth := config.Get().Docker.RegistryCredentialsForImage(ip.Script.ContainerImage)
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

	// fallbackToLocal uses an existing local copy of the image when the pull
	// fails. The image is looked up by reference, so equivalent forms such as
	// "alpine:latest" and "docker.io/library/alpine:latest" both match.
	fallbackToLocal := func(pullErr error) error {
		if _, ierr := ip.client.ImageInspect(ip.context(), ip.Script.ContainerImage); ierr != nil {
			if !client.IsErrNotFound(ierr) {
				return ierr
			}
			return pullErr
		}

		log.WithFields(log.Fields{
			"image": ip.Script.ContainerImage,
			"err":   pullErr.Error(),
		}).Warn("unable to pull requested image from remote source, however the image exists locally")
		return nil
	}

	r, err := ip.client.ImagePull(ip.context(), ip.Script.ContainerImage, imagePullOptions)
	if err != nil {
		return fallbackToLocal(err)
	}
	defer r.Close()

	log.WithField("image", ip.Script.ContainerImage).Debug("pulling docker image... this could take a bit of time")

	// Block continuation until the image has been pulled successfully. Docker
	// reports a failed pull inside the stream, so check it for errors.
	if err := docker.ReadImagePull(r, func(status string) {
		log.WithField("image", ip.Script.ContainerImage).Debug(status)
	}); err != nil {
		if docker.IsImagePullStreamError(err) {
			return fallbackToLocal(err)
		}
		return err
	}

	return nil
}

// BeforeExecute runs before the container is executed. This pulls down the
// required docker container image as well as writes the installation script to
// the disk. This process is executed in an async manner, if either one fails
// the error is returned.
func (ip *InstallationProcess) BeforeExecute() error {
	if err := ip.writeScriptToDisk(); err != nil {
		return errors.WithMessage(err, "failed to write installation script to disk")
	}
	if err := ip.pullInstallationImage(); err != nil {
		return errors.WithMessage(err, "failed to pull updated installation container image for server")
	}
	if err := ip.RemoveContainer(); err != nil {
		return errors.WithMessage(err, "failed to remove existing install container for server")
	}
	return nil
}

// GetLogPath returns the log path for the installation process.
func (ip *InstallationProcess) GetLogPath() string {
	return filepath.Join(config.Get().System.LogDirectory, "/install", ip.Server.ID()+".log")
}

// AfterExecute cleans up after the execution of the installation process.
// This grabs the logs from the process to store in the server configuration
// directory, and then destroys the associated installation container.
func (ip *InstallationProcess) AfterExecute(containerId string) error {
	defer ip.RemoveContainer()

	ip.Server.Log().WithField("container_id", containerId).Debug("pulling installation logs for server")
	reader, err := ip.client.ContainerLogs(ip.Server.Context(), containerId, container.LogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Follow:     false,
	})

	if err != nil {
		if !client.IsErrNotFound(err) {
			return err
		}
		// The installer container was removed before its output could be read,
		// for example by a container prune. There is nothing to copy into the
		// installation log, and the reader is nil.
		ip.Server.Log().WithField("container_id", containerId).Warn("installation container no longer exists, skipping installation log")
		return nil
	}
	defer reader.Close()

	// Get kernel version using the kernel package
	v, err := kernel.GetKernelVersion()
	if err != nil {
		return err
	}

	f, err := os.OpenFile(ip.GetLogPath(), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	// We write the contents of the container output to a more "permanent" file so that they
	// can be referenced after this container is deleted. We'll also include the environment
	// variables passed into the container to make debugging things a little easier.
	ip.Server.Log().WithField("path", ip.GetLogPath()).Debug("writing most recent installation logs to disk")

	tmpl, err := template.New("header").Parse(`FeatherPanel Server Installation Log

|
| Details
| ------------------------------
  Server UUID:          {{.Server.ID}}
  Container Image:      {{.Script.ContainerImage}}
  Container Entrypoint: {{.Script.Entrypoint}}
  Kernel Version:       {{.KernelVersion}}

|
| Environment Variables
| ------------------------------
{{ range $key, $value := .Environment }}  {{ $value }}
{{ end }}

|
| Script Output
| ------------------------------
`)
	if err != nil {
		return err
	}

	// Create a data structure that includes both the InstallationProcess and the kernel version
	data := struct {
		*InstallationProcess
		KernelVersion string
		Environment   []string
	}{
		InstallationProcess: ip,
		KernelVersion:       v.String(),
		Environment:         redactEnvironment(ip.Server.GetEnvironmentVariables()),
	}

	if err := tmpl.Execute(f, data); err != nil {
		return err
	}

	if _, err := io.Copy(f, reader); err != nil {
		return err
	}

	return nil
}

// Execute executes the installation process inside a specially created docker
// container.
func (ip *InstallationProcess) Execute() (string, error) {
	// Create a child context that is canceled once this function is done running. This
	// will also be canceled if the parent context (from the Server struct) is canceled
	// which occurs if the server is deleted.
	ctx, cancel := context.WithCancel(ip.context())
	defer cancel()

	conf := &container.Config{
		Hostname:     "installer",
		AttachStdout: true,
		AttachStderr: true,
		AttachStdin:  true,
		OpenStdin:    true,
		Tty:          true,
		Cmd:          []string{ip.Script.Entrypoint, "/mnt/install/install.sh"},
		Image:        ip.Script.ContainerImage,
		Env:          ip.Server.GetEnvironmentVariables(),
		Labels: map[string]string{
			"Service":       "FeatherPanel",
			"ContainerType": "server_installer",
		},
	}

	cfg := config.Get()
	tmpfsSize := strconv.Itoa(int(cfg.Docker.TmpfsSize))
	var dns []string
	if len(cfg.Docker.Network.Dns) > 0 {
		dns = cfg.Docker.Network.Dns
	}
	hostConf := &container.HostConfig{
		Mounts: []mount.Mount{
			{
				Target:   "/mnt/server",
				Source:   ip.Server.Filesystem().Path(),
				Type:     mount.TypeBind,
				ReadOnly: false,
			},
			{
				// The script only needs to be read, and must not be changed while
				// it is running.
				Target:   "/mnt/install",
				Source:   ip.tempDir(),
				Type:     mount.TypeBind,
				ReadOnly: true,
			},
		},
		Resources: ip.resourceLimits(),
		Tmpfs: map[string]string{
			"/tmp": "rw,exec,nosuid,size=" + tmpfsSize + "M",
		},
		DNS:         dns,
		LogConfig:   cfg.Docker.ContainerLogConfig(),
		NetworkMode: container.NetworkMode(cfg.Docker.Network.Mode),
		UsernsMode:  container.UsernsMode(cfg.Docker.UsernsMode),
		// Install scripts run as root, and commonly install packages, so they keep
		// the capabilities that needs. Drop the ones they do not need.
		SecurityOpt: []string{"no-new-privileges"},
		CapDrop: []string{
			"setpcap", "mknod", "audit_write", "net_raw", "sys_chroot",
		},
	}

	// Ensure the root directory for the server exists properly before attempting
	// to trigger the reinstall of the server. It is possible the directory would
	// not exist when this runs if Wings boots with a missing directory and a user
	// triggers a reinstall before trying to start the server.
	if err := ip.Server.EnsureDataDirectoryExists(); err != nil {
		return "", err
	}

	ip.Server.Log().WithField("install_script", ip.tempDir()+"/install.sh").Info("creating install container for server process")
	// Remove the temporary directory when the installation process finishes for this server container.
	defer func() {
		if err := os.RemoveAll(ip.tempDir()); err != nil {
			if !os.IsNotExist(err) {
				ip.Server.Log().WithField("error", err).Warn("failed to remove temporary data directory after install process")
			}
		}
	}()

	var netConf *network.NetworkingConfig = nil //In case when no networking config is needed set nil
	var serverNetConfig = config.Get().Docker.Network
	if "macvlan" == serverNetConfig.Driver { //Generate networking config for macvlan driver
		var defaultMapping = ip.Server.Config().Allocations.DefaultMapping
		ip.Server.Log().Debug("Set macvlan " + serverNetConfig.Name + " IP to " + defaultMapping.Ip)
		netConf = &network.NetworkingConfig{
			EndpointsConfig: map[string]*network.EndpointSettings{
				serverNetConfig.Name: { //Get network name from wings config
					IPAMConfig: &network.EndpointIPAMConfig{
						IPv4Address: defaultMapping.Ip,
					},
					IPAddress: defaultMapping.Ip, //Use default mapping ip address (wings support only one network per server)
					Gateway:   serverNetConfig.Interfaces.V4.Gateway,
				},
			},
		}
	}
	// Pass the networkings configuration or nil if none required
	r, err := ip.client.ContainerCreate(ctx, conf, hostConf, netConf, nil, ip.Server.ID()+"_installer")

	if err != nil {
		return "", err
	}

	ip.Server.Log().WithField("container_id", r.ID).Info("running installation script for server in container")
	if err := ip.client.ContainerStart(ctx, r.ID, container.StartOptions{}); err != nil {
		return "", err
	}

	docker.SetCpuBurst(ctx, ip.client, r.ID, hostConf.Resources.CPUQuota)

	// Process the install event in the background by listening to the stream output until the
	// container has stopped, at which point we'll disconnect from it.
	//
	// If there is an error during the streaming output just report it and do nothing else, the
	// install can still run, the console just won't have any output.
	go func(id string) {
		defer func() {
			if r := recover(); r != nil {
				ip.Server.Log().WithField("panic", r).WithField("stack", string(debug.Stack())).Error("recovered from a panic while streaming installation output")
			}
		}()
		ip.Server.Events().Publish(DaemonMessageEvent, "Starting installation process, this could take a few minutes...")
		if err := ip.StreamOutput(ctx, id); err != nil {
			ip.Server.Log().WithField("error", err).Warn("error connecting to server install stream output")
		}
	}(r.ID)

	sChan, eChan := ip.client.ContainerWait(ctx, r.ID, container.WaitConditionNotRunning)
	if err := ip.waitForInstallationContainer(sChan, eChan); err != nil {
		return r.ID, err
	}

	return r.ID, nil
}

func (ip *InstallationProcess) waitForInstallationContainer(sChan <-chan container.WaitResponse, eChan <-chan error) error {
	select {
	case err := <-eChan:
		if ip.ctx != nil && ip.ctx.Err() != nil && ip.Server.Context().Err() == nil {
			ip.Server.Events().Publish(DaemonMessageEvent, "Installation process aborted.")
			return ErrInstallAborted
		}
		ip.Server.Events().Publish(DaemonMessageEvent, "Installation process failed: "+err.Error())
		return err
	case response := <-sChan:
		if err := installationWaitError(response); err != nil {
			if !config.Get().System.CheckInstallExitCode {
				// Keep the historic behaviour unless the operator opted in, since
				// many install scripts exit non-zero after a usable install.
				ip.Server.Log().WithField("error", err).Warn("installation script did not exit cleanly; marking as successful because system.check_install_exit_code is disabled")
				ip.Server.Events().Publish(DaemonMessageEvent, "Installation script finished with an error ("+err.Error()+"), continuing anyway.")
				break
			}
			ip.Server.Events().Publish(DaemonMessageEvent, "Installation process failed: "+err.Error())
			return err
		}
	}

	ip.Server.Events().Publish(DaemonMessageEvent, "Installation process completed.")
	return nil
}

func installationWaitError(response container.WaitResponse) error {
	if response.Error != nil {
		message := strings.TrimSpace(response.Error.Message)
		if message == "" {
			message = "unknown container wait error"
		}

		return errors.Errorf("install: installation container wait failed: %s", message)
	}
	if response.StatusCode != 0 {
		return errors.Errorf("install: installation script exited with code %d", response.StatusCode)
	}

	return nil
}

// StreamOutput streams the output of the installation process to a log file in
// the server configuration directory, as well as to a websocket listener so
// that the process can be viewed in the panel by administrators.
func (ip *InstallationProcess) StreamOutput(ctx context.Context, id string) error {
	opts := container.LogsOptions{ShowStdout: true, ShowStderr: true, Follow: true}
	reader, err := ip.client.ContainerLogs(ctx, id, opts)
	if err != nil {
		return err
	}
	defer reader.Close()

	err = system.ScanReader(reader, ip.Server.Sink(system.InstallSink).Push)
	if err != nil && !errors.Is(err, context.Canceled) {
		ip.Server.Log().WithFields(log.Fields{"container_id": id, "error": err}).Warn("error processing install output lines")
	}
	return nil
}

// resourceLimits returns resource limits for the installation container. This
// looks at the globally defined install container limits and attempts to use
// the higher of the two (defined limits & server limits). This allows for servers
// with super low limits (e.g. Discord bots with 128Mb of memory) to perform more
// intensive installation processes if needed.
//
// This also avoids a server with limits such as 4GB of memory from accidentally
// consuming 2-5x the defined limits during the install process and causing
// system instability.
func (ip *InstallationProcess) resourceLimits() container.Resources {
	limits := config.Get().Docker.InstallerLimits

	// Create a copy of the configuration, so we're not accidentally making
	// changes to the underlying server build data.
	c := ip.Server.cfg.snapshot()
	cfg := c.Build
	if cfg.MemoryLimit < limits.Memory {
		cfg.MemoryLimit = limits.Memory
	}
	// Only apply the CPU limit if neither one is currently set to unlimited. If the
	// installer CPU limit is unlimited don't even waste time with the logic, just
	// set the config to unlimited for this.
	if limits.Cpu == 0 {
		cfg.CpuLimit = 0
	} else if cfg.CpuLimit != 0 && cfg.CpuLimit < limits.Cpu {
		cfg.CpuLimit = limits.Cpu
	}

	resources := cfg.AsContainerResources()
	// Installation scripts can need more processes than the server itself, for example
	// when compiling, so use a higher limit than the server's.
	pids := max(config.Get().Docker.ContainerPidLimit, installerPidLimit)
	resources.PidsLimit = &pids

	return resources
}

// installerPidLimit is the lowest limit on the number of processes in an
// installation container.
const installerPidLimit int64 = 4096

// SyncInstallState makes an HTTP request to the Panel instance notifying it that
// the server has completed the installation process, and what the state of the
// server is.
func (s *Server) SyncInstallState(successful, reinstall bool) error {
	return s.client.SetInstallationStatus(s.Context(), s.ID(), remote.InstallStatusRequest{
		Successful: successful,
		Reinstall:  reinstall,
	})
}

// redactedValue replaces the value of a sensitive variable in the installation log.
const redactedValue = "********"

// minSearchedSecretLength is the length a sensitive value needs before it is also
// searched for in the other variables: shorter values ("1", "true", "false")
// would hide unrelated text.
const minSearchedSecretLength = 6

// sensitiveKeyWords are matched anywhere in a variable name, sensitiveKeyParts
// only as a whole part of it (RCON_PASS, API_KEY, STEAM_ACC for the Steam game
// server token), so names like BYPASS_CHECK or MONKEY_MODE are kept.
var (
	sensitiveKeyWords = []string{"PASSWORD", "PASSWD", "TOKEN", "SECRET", "CREDENTIAL", "LICENSE", "PRIVATE", "APIKEY", "WEBHOOK", "RCONPASS"}
	sensitiveKeyParts = []string{"PASS", "PW", "PWD", "KEY", "AUTH", "ACC", "GSLT"}
)

// isSensitiveVariable reports whether the value of the environment variable with
// this name looks like a password, a token or a key.
func isSensitiveVariable(name string) bool {
	name = strings.ToUpper(name)
	for _, word := range sensitiveKeyWords {
		if strings.Contains(name, word) {
			return true
		}
	}
	for _, part := range strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		for _, p := range sensitiveKeyParts {
			if part == p {
				return true
			}
		}
	}
	return false
}

// redactEnvironment hides the values of sensitive variables before they are
// written to the installation log, which the Panel can show to subusers. Those
// values are also hidden wherever they appear in another variable, such as
// STARTUP, which holds the start command with every variable already replaced.
func redactEnvironment(env []string) []string {
	var secrets []string
	out := make([]string, len(env))
	for i, e := range env {
		name, value, ok := strings.Cut(e, "=")
		if ok && value != "" && isSensitiveVariable(name) {
			if len(value) >= minSearchedSecretLength {
				secrets = append(secrets, value)
			}
			out[i] = name + "=" + redactedValue
			continue
		}
		out[i] = e
	}
	if len(secrets) == 0 {
		return out
	}

	// Replace the longest values first, so a secret that contains another one is
	// fully hidden.
	sort.Slice(secrets, func(a, b int) bool { return len(secrets[a]) > len(secrets[b]) })
	pairs := make([]string, 0, len(secrets)*2)
	for _, secret := range secrets {
		pairs = append(pairs, secret, redactedValue)
	}
	replacer := strings.NewReplacer(pairs...)
	for i, e := range out {
		name, value, ok := strings.Cut(e, "=")
		if ok && value != redactedValue {
			out[i] = name + "=" + replacer.Replace(value)
		}
	}
	return out
}
