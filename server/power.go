package server

import (
	"context"
	"fmt"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/google/uuid"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/server/filesystem/quotas"
	"github.com/mythicalltd/featherwings/system"
)

type PowerAction string

// The power actions that can be performed for a given server. This taps into the given server
// environment and performs them in a way that prevents a race condition from occurring. For
// example, sending two "start" actions back to back will not process the second action until
// the first action has been completed.
//
// This utilizes a workerpool with a limit of one worker so that all the actions execute
// in a sync manner.
const (
	PowerActionStart     = "start"
	PowerActionStop      = "stop"
	PowerActionRestart   = "restart"
	PowerActionTerminate = "kill"
)

// IsValid checks if the power action being received is valid.
func (pa PowerAction) IsValid() bool {
	return pa == PowerActionStart ||
		pa == PowerActionStop ||
		pa == PowerActionTerminate ||
		pa == PowerActionRestart
}

func (pa PowerAction) IsStart() bool {
	return pa == PowerActionStart || pa == PowerActionRestart
}

// terminateBootWait is how long a termination event waits for a start or restart
// that is still booting the server before terminating without the power lock.
var terminateBootWait = 30 * time.Second

// isBooting reports whether the server process is offline or starting. When the
// power lock is held in one of these states, a start or restart is running its
// pre-boot steps or creating and starting the container.
func (s *Server) isBooting() bool {
	st := s.Environment.State()
	return st == environment.ProcessOfflineState || st == environment.ProcessStartingState
}

// ExecutingPowerAction checks if there is currently a power action being
// processed for the server.
func (s *Server) ExecutingPowerAction() bool {
	return s.powerLock.IsLocked()
}

// HandlePowerAction is a helper function that can receive a power action and then process the
// actions that need to occur for it. This guards against someone calling Start() twice at the
// same time, or trying to restart while another restart process is currently running.
//
// However, the code design for the daemon does depend on the user correctly calling this
// function rather than making direct calls to the start/stop/restart functions on the
// environment struct.
func (s *Server) HandlePowerAction(action PowerAction, waitSeconds ...int) error {
	return s.handlePowerAction(action, false, waitSeconds...)
}

func (s *Server) handlePowerAction(action PowerAction, fromCrashDetection bool, waitSeconds ...int) error {
	if s.IsInstalling() || s.IsTransferring() || s.IsRestoring() {
		if s.IsRestoring() {
			return ErrServerIsRestoring
		} else if s.IsTransferring() {
			return ErrServerIsTransferring
		}
		return ErrServerIsInstalling
	}

	lockId, _ := uuid.NewUUID()
	log := s.Log().WithField("lock_id", lockId.String()).WithField("action", action)

	cleanup := func() {
		log.Info("releasing exclusive lock for power action")
		s.powerLock.Release()
	}

	var wait int
	if len(waitSeconds) > 0 && waitSeconds[0] > 0 {
		wait = waitSeconds[0]
	}

	log.WithField("wait_seconds", wait).Debug("acquiring power action lock for instance")
	// Only attempt to acquire a lock on the process if this is not a termination event. We want to
	// just allow those events to pass right through for good reason. If a server is currently trying
	// to process a power action but has gotten stuck you still should be able to pass through the
	// terminate event. The good news here is that doing that oftentimes will get the stuck process to
	// move again, and naturally continue through the process.
	if action != PowerActionTerminate {
		// Determines if we should wait for the lock or not. If a value greater than 0 is passed
		// into this function we will wait that long for a lock to be acquired.
		if wait > 0 {
			ctx, cancel := context.WithTimeout(s.ctx, time.Second*time.Duration(wait))
			defer cancel()

			// Attempt to acquire a lock on the power action lock for up to 30 seconds. If more
			// time than that passes an error will be propagated back up the chain and this
			// request will be aborted.
			if err := s.powerLock.TryAcquire(ctx); err != nil {
				return errors.Wrap(err, fmt.Sprintf("could not acquire lock on power action after %d seconds", wait))
			}
		} else {
			// If no wait duration was provided we will attempt to immediately acquire the lock
			// and bail out with a context deadline error if it is not acquired immediately.
			if err := s.powerLock.Acquire(); err != nil {
				return errors.Wrap(err, "failed to acquire exclusive lock for power actions")
			}
		}

		log.Info("acquired exclusive lock on power actions, processing event...")
		defer cleanup()
	} else {
		// Still try to acquire the lock if terminating, and it is available, just so that
		// other power actions are blocked until it has completed. However, if it cannot be
		// acquired we won't stop the entire process.
		//
		// If we did successfully acquire the lock, make sure we release it once we're done
		// executiong the power actions.
		err := s.powerLock.Acquire()

		// If the lock is held while the server is offline or starting, a start or restart is
		// running its pre-boot steps or creating and starting the container. Terminating now
		// races that boot: the kill is either lost because there is no container to kill yet,
		// or the server is marked offline right before the boot starts the container, leaving
		// a running server that reports itself as offline. Wait for the boot to finish and
		// then terminate the process it started. If the boot does not finish in time, fall
		// back to terminating without the lock so a stuck process can still be killed.
		if errors.Is(err, system.ErrLockerLocked) && s.isBooting() {
			log.Info("waiting for the server to finish booting before processing termination event")
			ctx, cancel := context.WithTimeout(s.ctx, terminateBootWait)
			defer cancel()
			err = s.powerLock.TryAcquire(ctx)
		}

		if err == nil {
			log.Info("acquired exclusive lock on power actions, processing event...")
			defer cleanup()
		} else if errors.Is(err, system.ErrLockerDestroyed) {
			// The server is being deleted.
			return err
		} else {
			log.Warn("failed to acquire exclusive lock, ignoring failure for termination event")
		}
	}

	switch action {
	case PowerActionStart:
		st := s.Environment.State()
		if st != environment.ProcessOfflineState && st != environment.ProcessErrorState {
			return ErrIsRunning
		}

		if !fromCrashDetection {
			s.crasher.ResetConsecutiveRestarts()
		}

		// Run the pre-boot logic for the server before processing the environment start.
		if err := s.onBeforeStart(); err != nil {
			return err
		}

		s.setRuntimeStatus(RuntimeStatusOK, "")
		return s.Environment.Start(s.Context())
	case PowerActionStop:
		// We're specifically waiting for the process to be stopped here, otherwise the lock is
		// released too soon, and you can rack up all sorts of issues.
		return s.Environment.WaitForStop(s.Context(), time.Minute*10, true)
	case PowerActionRestart:
		// Stop first, then always destroy the container so Start recreates it with synced Panel
		// launch parameters. WaitForStop alone is not enough: Terminate can report success while
		// Docker still has a Running container, and Environment.Start then short-circuits to
		// Attach — leaving the old command line in place (kill+start worked because kill left
		// the container stopped so Start ran OnBeforeStart remove+create).
		if err := s.Environment.WaitForStop(s.Context(), time.Minute*10, true); err != nil {
			s.Log().WithField("error", err).Warn("graceful stop during restart did not complete; forcing container destroy")
		}

		if err := s.Environment.Destroy(); err != nil {
			return errors.Wrap(err, "failed to destroy environment before restart")
		}

		if !fromCrashDetection {
			s.crasher.ResetConsecutiveRestarts()
		}

		if err := s.onBeforeStart(); err != nil {
			return err
		}

		s.setRuntimeStatus(RuntimeStatusOK, "")
		return s.Environment.Start(s.Context())
	case PowerActionTerminate:
		return s.Environment.Terminate(s.Context(), "SIGKILL")
	}

	return errors.New("attempting to handle unknown power action")
}

// Execute a few functions before actually calling the environment start commands. This ensures
// that everything is ready to go for environment booting, and that the server can even be started.
func (s *Server) onBeforeStart() error {
	// Sync also applies the new environment variables and process resource limits
	// to the environment.
	s.Log().Info("syncing server configuration with panel")
	if err := s.Sync(); err != nil {
		return errors.WithMessage(err, "unable to sync server data from Panel instance")
	}

	// Disallow start & restart if the server is suspended. Do this check after performing a sync
	// action with the Panel to ensure that we have the most up-to-date information for that server.
	if s.IsSuspended() {
		return ErrSuspended
	}

	// Disallow start when the transfer quota is used up and the panel asks for the
	// server to stay stopped until the next period.
	if err := s.checkBandwidthBeforeStart(); err != nil {
		return err
	}

	// If a server has unlimited disk space, we don't care enough to block the startup to check remaining.
	// However, we should trigger a size anyway, as it'd be good to kick it off for other processes.
	if config.Get().System.Quotas.Enabled {
		s.PublishConsoleOutputFromDaemon("checking disk space via quota, just a second")
		used, err := quotas.GetQuota(s.Config().Uuid)
		if err != nil {
			log.WithField("error", err).Error("failed to get quota for server")
			return err
		}
		if s.DiskSpace() > 0 && used >= s.DiskSpace() {
			return errors.New("currently used disk space is more than allocated")
		}
	} else if s.DiskSpace() <= 0 {
		s.Filesystem().HasSpaceAvailable(true)
	} else {
		s.PublishConsoleOutputFromDaemon("Checking server disk space usage (cached; refreshing in background if needed)...")
		if err := s.Filesystem().HasSpaceErr(true); err != nil {
			return err
		}
	}

	// Update the configuration files defined for the server before beginning the boot process.
	// This process executes a bunch of parallel updates, so we just block until that process
	// is complete. Any errors as a result of this will just be bubbled out in the logger,
	// we don't need to actively do anything about it at this point, worse comes to worst the
	// server starts in a weird state and the user can manually adjust.
	s.PublishConsoleOutputFromDaemon("Updating process configuration files...")
	s.Log().Debug("updating server configuration files...")
	s.UpdateConfigurationFiles()
	s.Log().Debug("updated server configuration files")

	if config.Get().System.CheckPermissionsOnBoot {
		s.PublishConsoleOutputFromDaemon("Ensuring file permissions are set correctly, this could take a few seconds...")
		// Ensure all the server file permissions are set correctly before booting the process.
		s.Log().Debug("chowning server root directory...")
		if err := s.Filesystem().Chown("/"); err != nil {
			return errors.WithMessage(err, "failed to chown root server directory during pre-boot process")
		}
	}

	s.Log().Info("completed server preflight, starting boot process...")
	return nil
}
