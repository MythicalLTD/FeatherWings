package docker

import (
	"context"
	"os"
	"strings"
	"sync"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/client"

	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/remote"
)

// PortUnbinderFunc is a function type for unbinding ports
type PortUnbinderFunc func(port int)

// Global port unbinder hook - set by modules that need to unbind ports
// Using atomic pointer to prevent data races
var (
	globalPortUnbinderMu sync.RWMutex
	globalPortUnbinder   PortUnbinderFunc
)

// RegisterPortUnbinder registers a port unbinder callback
// This should be called by modules during initialization
func RegisterPortUnbinder(unbinder PortUnbinderFunc) {
	globalPortUnbinderMu.Lock()
	defer globalPortUnbinderMu.Unlock()
	globalPortUnbinder = unbinder
}

// getPortUnbinder safely retrieves the port unbinder function
func getPortUnbinder() PortUnbinderFunc {
	globalPortUnbinderMu.RLock()
	defer globalPortUnbinderMu.RUnlock()
	return globalPortUnbinder
}

// OnBeforeStart run before the container starts and get the process
// configuration from the Panel. This is important since we use this to check
// configuration files as well as ensure we always have the latest version of
// an egg available for server processes.
//
// This process will also confirm that the server environment exists and is in
// a bootable state. This ensures that unexpected container deletion while Wings
// is running does not result in the server becoming un-bootable.
func (e *Environment) OnBeforeStart(ctx context.Context) error {
	// Unbind ports before starting container to prevent port binding conflicts
	// This is especially important when restarting after a crash, as modules may still have ports bound
	unbinder := getPortUnbinder()
	if unbinder != nil {
		allocations := e.Configuration.Allocations()
		if allocations.DefaultMapping != nil && allocations.DefaultMapping.Port != 0 {
			unbinder(allocations.DefaultMapping.Port)
		}
		// Also unbind any mapped ports
		for _, ports := range allocations.Mappings {
			for _, port := range ports {
				unbinder(port)
			}
		}
	}

	// Always destroy and re-create the server container to ensure that synced data from the Panel is used.
	// Force is required so a still-running or stuck container cannot block recreate (Environment.Start
	// otherwise may have already short-circuited, but crash recovery and other callers rely on this).
	if err := e.client.ContainerRemove(ctx, e.Id, container.RemoveOptions{RemoveVolumes: true, Force: true}); err != nil {
		if !client.IsErrNotFound(err) {
			return errors.WrapIf(err, "environment/docker: failed to remove container during pre-boot")
		}
	}

	// The Create() function will check if the container exists in the first place, and if
	// so just silently return without an error. Otherwise, it will try to create the necessary
	// container and data storage directory.
	//
	// This won't actually run an installation process however, it is just here to ensure the
	// environment gets created properly if it is missing and the server is started. We're making
	// an assumption that all the files will still exist at this point.
	if err := e.Create(); err != nil {
		return err
	}

	return nil
}

// Start will start the server environment and begins piping output to the event
// listeners for the console. If a container does not exist, or needs to be
// rebuilt that will happen in the call to OnBeforeStart().
func (e *Environment) Start(ctx context.Context) error {
	sawError := false

	// If sawError is set to true there was an error somewhere in the pipeline that
	// got passed up, but we also want to ensure we set the server to be offline at
	// that point.
	defer func() {
		if sawError {
			// If we don't set it to stopping first, you'll trigger crash detection which
			// we don't want to do at this point since it'll just immediately try to do the
			// exact same action that lead to it crashing in the first place...
			e.SetState(environment.ProcessStoppingState)
			e.SetState(environment.ProcessOfflineState)
		}
	}()

	if c, err := e.ContainerInspect(ctx); err != nil {
		// Do nothing if the container is not found, we just don't want to continue
		// to the next block of code here. This check was inlined here to guard against
		// a nil-pointer when checking c.State below.
		if !client.IsErrNotFound(err) {
			return errors.WrapIf(err, "environment/docker: failed to inspect container")
		}
	} else {
		// If the server is running update our internal state and continue on with the attach.
		if c.State.Running {
			e.SetState(environment.ProcessRunningState)
			e.applyCpuBurst(ctx)

			return e.Attach(ctx)
		}

		// Truncate the log file, so we don't end up outputting a bunch of useless log information
		// to the websocket and whatnot. Check first that the path and file exist before trying
		// to truncate them.
		if _, err := os.Stat(c.LogPath); err == nil {
			if err := os.Truncate(c.LogPath, 0); err != nil {
				return errors.Wrap(err, "environment/docker: failed to truncate instance logs")
			}
		}
	}

	e.SetState(environment.ProcessStartingState)

	// Set this to true for now, we will set it to false once we reach the
	// end of this chain.
	sawError = true

	// Pre-boot can recreate the container (remove + create + image pull). Bound it so a
	// hung Docker/containerd cannot leave the server stuck in "starting" forever.
	// Image pulls are handled inside Create with their own longer timeout.
	bctx, bcancel := context.WithTimeout(ctx, time.Minute*2)
	defer bcancel()

	// Run the before start function and wait for it to finish. This will validate that the container
	// exists on the system, and rebuild the container if that is required for server booting to
	// occur.
	if err := e.OnBeforeStart(bctx); err != nil {
		return errors.WrapIf(err, "environment/docker: failed to run pre-boot process")
	}

	// If we cannot start & attach to the container in 30 seconds something has gone
	// quite sideways, and we should stop trying to avoid a hanging situation.
	actx, cancel := context.WithTimeout(ctx, time.Second*30)
	defer cancel()

	// You must attach to the instance _before_ you start the container. If you do this
	// in the opposite order you'll enter a deadlock condition where we're attached to
	// the instance successfully, but the container has already stopped and you'll get
	// the entire program into a very confusing state.
	//
	// By explicitly attaching to the instance before we start it, we can immediately
	// react to errors/output stopping/etc. when starting.
	if err := e.attach(actx, e.containerAttachOrGiveUp); err != nil {
		return errors.WrapIf(err, "environment/docker: failed to attach to container")
	}

	if err := e.client.ContainerStart(actx, e.Id, container.StartOptions{}); err != nil {
		return errors.WrapIf(err, "environment/docker: failed to start container")
	}

	e.applyCpuBurst(actx)

	// No errors, good to continue through.
	sawError = false
	return nil
}

// Stop stops the container that the server is running in. This will allow up to
// 30 seconds to pass before the container is forcefully terminated if we are
// trying to stop it without using a command sent into the instance.
//
// You most likely want to be using WaitForStop() rather than this function,
// since this will return as soon as the command is sent, rather than waiting
// for the process to be completed stopped.
func (e *Environment) Stop(ctx context.Context) error {
	e.mu.RLock()
	s := e.meta.Stop
	e.mu.RUnlock()

	// A native "stop" as the Type field value will just skip over all of this
	// logic and end up only executing the container stop command (which may or
	// may not work as expected).
	if s.Type == "" || s.Type == remote.ProcessStopSignal {

		log.WithField("signal_value", s.Value).Debug("stopping server using signal")

		var signal string
		// Handle a few common cases, otherwise just fall through and use the default SIGKILL.
		switch strings.ToUpper(s.Value) {
		case "SIGABRT":
			signal = "SIGABRT"
		case "SIGINT", "C":
			signal = "SIGINT"
		case "SIGTERM":
			signal = "SIGTERM"
		default:
			signal = "SIGKILL"
		}
		return e.Terminate(ctx, signal)
	}

	// If the process is already offline don't switch it back to stopping. Just leave it how
	// it is and continue through to the stop handling for the process.
	// I'm not certain if this should still be here but it seems to work with it and without it so I leave it here.
	if e.st.Load() != environment.ProcessOfflineState {
		e.SetState(environment.ProcessStoppingState)
	}

	// Only attempt to send the stop command to the instance if we are actually attached to
	// the instance. If we are not for some reason, just send the container stop event.
	if e.IsAttached() && s.Type == remote.ProcessStopCommand {
		return e.SendCommand(s.Value)
	}

	if s.Type == "" {
		log.WithField("container_id", e.Id).Warn("no stop configuration detected for environment, using termination procedure")
	}

	// Allow the stop action to run for however long it takes, similar to executing a command
	// and using a different logic pathway to wait for the container to stop successfully.
	//
	// Using a negative timeout here will allow the container to stop gracefully,
	// rather than forcefully terminating it.  Value is in seconds, but -1 is
	// treated as indefinitely.
	timeout := -1
	if err := e.client.ContainerStop(ctx, e.Id, container.StopOptions{Timeout: &timeout}); err != nil {
		// If the container does not exist just mark the process as stopped and return without
		// an error.
		if client.IsErrNotFound(err) {
			e.SetStream(nil)
			e.SetState(environment.ProcessOfflineState)
			return nil
		}
		return errors.Wrap(err, "environment/docker: cannot stop container")
	}

	return nil
}

// terminateTimeout bounds terminating a container that did not stop. It leaves
// room for the inspect, the kill and the wait Terminate does.
const terminateTimeout = 3 * DefaultDockerOpTimeout

// WaitForStop attempts to gracefully stop a server using the defined stop
// command. If the server does not stop after seconds have passed, an error will
// be returned, or the instance will be terminated forcefully depending on the
// value of the second argument.
//
// Calls to Environment.Terminate() in this function use their own timeout since
// we don't want to prevent termination of the server instance just because the
// context.WithTimeout() has expired or the context passed was canceled.
func (e *Environment) WaitForStop(ctx context.Context, duration time.Duration, terminate bool) error {
	tctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()

	// If the parent context is canceled, abort the timed context for termination.
	go func() {
		select {
		case <-ctx.Done():
			cancel()
		case <-tctx.Done():
			// When the timed context is canceled, terminate this routine since we no longer
			// need to worry about the parent routine being canceled.
			break
		}
	}()

	doTermination := func(s string) error {
		e.log().WithField("step", s).WithField("duration", duration).Warn("container stop did not complete in time, terminating process...")
		// The parent context may be canceled already, which must not prevent the
		// process from being killed.
		termCtx, termCancel := context.WithTimeout(context.WithoutCancel(ctx), terminateTimeout)
		defer termCancel()
		return e.Terminate(termCtx, "SIGKILL")
	}

	// We pass through the timed context for this stop action so that if one of the
	// internal docker calls fails to ever finish before we've exhausted the time limit
	// the resources get cleaned up, and the exection is stopped. If the process could
	// not be asked to stop for any reason, fall back to terminating it when allowed.
	if err := e.Stop(tctx); err != nil {
		if terminate {
			e.log().WithField("error", err).Warn("failed to stop container")
			return doTermination("stop")
		}
		return err
	}

	// Block the return of this function until the container as been marked as no
	// longer running. If this wait does not end by the time seconds have passed,
	// attempt to terminate the container, or return an error.
	ok, errChan := e.client.ContainerWait(tctx, e.Id, container.WaitConditionNotRunning)
	select {
	case <-ctx.Done():
		if err := ctx.Err(); err != nil {
			if terminate {
				return doTermination("parent-context")
			}
			return err
		}
	case err := <-errChan:
		// If the error stems from the container not existing there is no point in wasting
		// CPU time to then try and terminate it.
		if err == nil || client.IsErrNotFound(err) {
			return nil
		}
		if terminate {
			if !errors.Is(err, context.DeadlineExceeded) {
				e.log().WithField("error", err).Warn("error while waiting for container stop; terminating process")
			}
			return doTermination("wait")
		}
		return errors.WrapIf(err, "environment/docker: error waiting on container to enter \"not-running\" state")
	case <-ok:
	}

	return nil
}

// Terminate forcefully terminates the container using the signal provided.
func (e *Environment) Terminate(ctx context.Context, signal string) error {
	// Always use a bounded inspect so a hung Docker daemon cannot block terminate
	// before we even send a signal (FeatherPanel#199).
	inspectCtx, inspectCancel := context.WithTimeout(ctx, DefaultDockerOpTimeout)
	c, err := e.ContainerInspect(inspectCtx)
	inspectCancel()
	if err != nil {
		// Treat missing containers as an okay error state, means it is obviously
		// already terminated at this point.
		if client.IsErrNotFound(err) {
			return nil
		}
		return errors.WithStack(err)
	}

	if !c.State.Running {
		// If the container is not running, but we're not already in a stopped state go ahead
		// and update things to indicate we should be completely stopped now. Set to stopping
		// first so crash detection is not triggered.
		if e.st.Load() != environment.ProcessOfflineState {
			e.SetState(environment.ProcessStoppingState)
			e.SetState(environment.ProcessOfflineState)
		}

		return nil
	}

	// We set it to stopping then offline to prevent crash detection from being triggered.
	e.SetState(environment.ProcessStoppingState)

	// Send the initial signal to the container.
	killCtx, killCancel := context.WithTimeout(ctx, DefaultDockerOpTimeout)
	err = e.client.ContainerKill(killCtx, e.Id, signal)
	killCancel()
	if err != nil && !client.IsErrNotFound(err) {
		return errors.WithStack(err)
	}

	// Wait for up to 10 seconds, polling every 500ms, to check if the container has stopped.
	// Each poll uses its own timeout so a single hung inspect cannot starve the wall clock.
	const checkInterval = 500 * time.Millisecond
	const timeout = 10 * time.Second

	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return errors.WithStack(ctx.Err())
		case <-ticker.C:
			pollCtx, pollCancel := context.WithTimeout(ctx, DefaultDockerOpTimeout)
			c, err := e.ContainerInspect(pollCtx)
			pollCancel()
			if err != nil {
				if client.IsErrNotFound(err) {
					// Container is gone, consider it stopped.
					e.SetState(environment.ProcessOfflineState)
					return nil
				}
				// Inspect timed out / failed — treat as unresponsive runtime and force offline.
				if errors.Is(err, context.DeadlineExceeded) || time.Now().After(deadline) {
					e.log().WithField("error", err).Warn("container inspect failed during terminate; forcing offline")
					e.SetState(environment.ProcessOfflineState)
					return errors.WithStack(err)
				}
				return errors.WithStack(err)
			}

			if !c.State.Running {
				// Container has stopped, update the state and exit.
				e.SetState(environment.ProcessOfflineState)
				return nil
			}

			if time.Now().After(deadline) {
				// Timeout reached, send SIGKILL as a last resort.
				finalCtx, finalCancel := context.WithTimeout(context.Background(), DefaultDockerOpTimeout)
				if err := e.client.ContainerKill(finalCtx, e.Id, "SIGKILL"); err != nil && !client.IsErrNotFound(err) {
					finalCancel()
					e.SetState(environment.ProcessOfflineState)
					return errors.WithStack(err)
				}
				finalCancel()
				e.log().WithFields(log.Fields{
					"id": e.Id,
				}).Debug("Sent SIGKILL to container: graceful shutdown timed out")

				// Confirm the container actually left the running state. Returning success while
				// Docker still reports Running lets restart attach to the old instance and skip
				// container recreate (launch parameters never apply).
				confirmDeadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(confirmDeadline) {
					confirmCtx, confirmCancel := context.WithTimeout(context.Background(), DefaultDockerOpTimeout)
					c, err := e.ContainerInspect(confirmCtx)
					confirmCancel()
					if err != nil {
						if client.IsErrNotFound(err) {
							e.SetState(environment.ProcessOfflineState)
							return nil
						}
						break
					}
					if !c.State.Running {
						e.SetState(environment.ProcessOfflineState)
						return nil
					}
					time.Sleep(checkInterval)
				}

				e.SetState(environment.ProcessOfflineState)
				return errors.New("environment/docker: container still running after SIGKILL")
			}
		}
	}
}
