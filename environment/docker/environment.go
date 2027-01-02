package docker

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/docker/docker/api/types"
	"github.com/docker/docker/client"

	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/events"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/system"
)

// DefaultDockerOpTimeout bounds non-streaming Docker API calls that previously
// used context.Background() and could hang indefinitely under Docker/containerd desync.
const DefaultDockerOpTimeout = 15 * time.Second

type Metadata struct {
	Image string
	Stop  remote.ProcessStopConfiguration
}

// Ensure that the Docker environment is always implementing all the methods
// from the base environment interface.
var _ environment.ProcessEnvironment = (*Environment)(nil)

type Environment struct {
	mu sync.RWMutex

	// The public identifier for this environment. In this case it is the Docker container
	// name that will be used for all instances created under it.
	Id string

	// The environment configuration.
	Configuration *environment.Configuration

	meta *Metadata

	// The Docker client being used for this instance.
	client *client.Client

	// Controls the hijacked response stream which exists only when we're attached to
	// the running container instance.
	stream *types.HijackedResponse

	// Holds the active Docker stats body so a superseding stream can close the
	// previous reader when pollResources reopens after EOF/stall.
	stats io.ReadCloser

	// Guards the single resource polling goroutine. Re-attaching to a container
	// that Wings already believes it is attached to (crash/restart races) never
	// started a poller, which left CPU and memory at 0 while the console worked.
	// pollNext holds a request made while a loop was running (for example by a
	// replacement attach session); the running loop hands over to it on exit.
	pollMu     sync.Mutex
	pollActive bool
	pollCtx    context.Context
	pollNext   context.Context

	emitter *events.Bus

	logCallbackMx sync.Mutex
	logCallback   func([]byte)

	// Tracks the environment state.
	st *system.AtomicString
	// stateMu orders state changes and protects stateChangeHook.
	stateMu         sync.Mutex
	stateChangeHook func(state string)

	// reattachedAt and reattachedCount track how often attaching to a container
	// Docker reports running failed, so one that can't be attached to is
	// terminated instead of left running unmanaged. droppedAt and droppedCount
	// track lost streams, to slow down attaching to one that keeps losing it.
	// Guarded by mu.
	reattachedAt    time.Time
	reattachedCount int
	droppedAt       time.Time
	droppedCount    int
}

// New creates a new base Docker environment. The ID passed through will be the
// ID that is used to reference the container from here on out. This should be
// unique per-server (we use the UUID by default). The container does not need
// to exist at this point.
func New(id string, m *Metadata, c *environment.Configuration) (*Environment, error) {
	cli, err := environment.Docker()
	if err != nil {
		return nil, err
	}

	e := &Environment{
		Id:            id,
		Configuration: c,
		meta:          m,
		client:        cli,
		st:            system.NewAtomicString(environment.ProcessOfflineState),
		emitter:       events.NewBus(),
	}

	return e, nil
}

func (e *Environment) log() *log.Entry {
	return log.WithField("environment", e.Type()).WithField("container_id", e.Id)
}

func (e *Environment) Type() string {
	return "docker"
}

// SetStream sets the current stream value from the Docker client. If a nil
// value is provided we assume that the stream is no longer operational and the
// instance is effectively offline.
func (e *Environment) SetStream(s *types.HijackedResponse) {
	e.mu.Lock()
	e.stream = s
	e.mu.Unlock()
}

// IsAttached determines if this process is currently attached to the
// container instance by checking if the stream is nil or not.
func (e *Environment) IsAttached() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.stream != nil
}

// Events returns an event bus for the environment.
func (e *Environment) Events() *events.Bus {
	return e.emitter
}

// Exists determines if the container exists in this environment. The ID passed
// through should be the server UUID since containers are created utilizing the
// server UUID as the name and docker will work fine when using the container
// name as the lookup parameter in addition to the longer ID auto-assigned when
// the container is created.
func (e *Environment) Exists() (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultDockerOpTimeout)
	defer cancel()
	_, err := e.ContainerInspect(ctx)
	if err != nil {
		// If this error is because the container instance wasn't found via Docker we
		// can safely ignore the error and just return false.
		if client.IsErrNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// IsRunning determines if the server's docker container is currently running.
// If there is no container present, an error will be raised (since this
// shouldn't be a case that ever happens under correctly developed
// circumstances).
//
// You can confirm if the instance wasn't found by using client.IsErrNotFound
// from the Docker API.
//
// @see docker/client/errors.go
func (e *Environment) IsRunning(ctx context.Context) (bool, error) {
	c, err := e.ContainerInspect(ctx)
	if err != nil {
		return false, err
	}
	return c.State.Running, nil
}

// ExitState returns the container exit state, the exit code and whether or not
// the container was killed by the OOM killer.
func (e *Environment) ExitState() (uint32, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultDockerOpTimeout)
	defer cancel()
	c, err := e.ContainerInspect(ctx)
	if err != nil {
		// I'm not entirely sure how this can happen to be honest. I tried deleting a
		// container _while_ a server was running and wings gracefully saw the crash and
		// created a new container for it.
		//
		// However, someone reported an error in Discord about this scenario happening,
		// so I guess this should prevent it? They didn't tell me how they caused it though
		// so that's a mystery that will have to go unsolved.
		//
		// @see https://github.com/pterodactyl/panel/issues/2003
		if client.IsErrNotFound(err) {
			return 1, false, nil
		}
		return 0, false, errors.WrapIf(err, "environment/docker: failed to inspect container")
	}
	return uint32(c.State.ExitCode), c.State.OOMKilled, nil
}

// Config returns the environment configuration allowing a process to make
// modifications of the environment on the fly.
func (e *Environment) Config() *environment.Configuration {
	e.mu.RLock()
	defer e.mu.RUnlock()

	return e.Configuration
}

// SetStopConfiguration sets the stop configuration for the environment.
func (e *Environment) SetStopConfiguration(c remote.ProcessStopConfiguration) {
	e.mu.Lock()
	e.meta.Stop = c
	e.mu.Unlock()
}

func (e *Environment) SetImage(i string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.meta.Image = i
}

func (e *Environment) State() string {
	return e.st.Load()
}

// SetState sets the state of the environment. This emits an event that server's
// can hook into to take their own actions and track their own state based on
// the environment.
func (e *Environment) SetState(state string) {
	e.setState("", state)
}

// SetStateIf sets the state like SetState, but only while the environment is in
// the expected state. It returns false if it is not.
func (e *Environment) SetStateIf(expected, state string) bool {
	return e.setState(expected, state)
}

// setState changes the state. An empty expected state matches any state.
func (e *Environment) setState(expected, state string) bool {
	if state != environment.ProcessOfflineState &&
		state != environment.ProcessStartingState &&
		state != environment.ProcessRunningState &&
		state != environment.ProcessStoppingState &&
		state != environment.ProcessErrorState {
		panic(errors.New(fmt.Sprintf("invalid server state received: %s", state)))
	}

	// State changes are applied one at a time, so the new state and the
	// notifications that follow it stay in the order the changes were made.
	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	if expected != "" && e.State() != expected {
		return false
	}

	// Emit the event to any listeners that are currently registered.
	if e.State() != state {
		// If the state changed make sure we update the internal tracking to note that.
		e.st.Store(state)
		if e.stateChangeHook != nil {
			e.stateChangeHook(state)
		}
		e.Events().Publish(environment.StateChangeEvent, state)
	}
	return true
}

// SetStateChangeHook sets a function that is called with the new state whenever
// the state changes, before the state change event is published. It runs in the
// goroutine that changed the state, so it must not block.
func (e *Environment) SetStateChangeHook(hook func(state string)) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	e.stateChangeHook = hook
}

func (e *Environment) SetLogCallback(f func([]byte)) {
	e.logCallbackMx.Lock()
	defer e.logCallbackMx.Unlock()

	e.logCallback = f
}
