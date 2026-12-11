package server

import (
	"fmt"
	"strconv"
	"sync"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/internal/models"
)

// CrashPolicy is the per server crash restart policy sent by the Panel. A nil
// field keeps the node wide value from the crash_detection configuration.
type CrashPolicy struct {
	// MaxRestarts is how many automatic restarts are allowed (within
	// WindowSeconds when it is set). 0 means unlimited.
	MaxRestarts *int `json:"max_restarts,omitempty"`
	// WindowSeconds is how long restarts are counted for. After this long
	// without a crash the counter starts again. 0 counts until the server is
	// started by hand.
	WindowSeconds *int `json:"window_seconds,omitempty"`
	// CooldownSeconds is the shortest time between two crashes for the second
	// one to still be restarted automatically. 0 always restarts.
	CooldownSeconds *int `json:"cooldown_seconds,omitempty"`
}

const (
	maxCrashPolicySeconds  = 7 * 24 * 60 * 60
	maxCrashPolicyRestarts = 1000
)

// crashLimits are the crash restart limits that apply to a server.
type crashLimits struct {
	cooldown    int
	maxRestarts int
	window      int
}

func clampPolicyValue(v *int, limit, fallback int) int {
	if v == nil || *v < 0 {
		return fallback
	}
	if *v > limit {
		return limit
	}
	return *v
}

// CrashLimits returns the crash restart limits for the server: the Panel's
// per server policy where it sets a value, otherwise the node wide setting.
func (c *Configuration) crashLimits() crashLimits {
	cd := config.Get().System.CrashDetection
	c.mu.RLock()
	p := c.CrashPolicy
	c.mu.RUnlock()
	l := crashLimits{cooldown: cd.Timeout, maxRestarts: cd.MaxRestarts}
	if p == nil {
		return l
	}
	l.cooldown = clampPolicyValue(p.CooldownSeconds, maxCrashPolicySeconds, l.cooldown)
	l.maxRestarts = clampPolicyValue(p.MaxRestarts, maxCrashPolicyRestarts, l.maxRestarts)
	l.window = clampPolicyValue(p.WindowSeconds, maxCrashPolicySeconds, 0)
	return l
}

type CrashHandler struct {
	mu sync.RWMutex

	// Tracks the time of the last server crash event.
	lastCrash time.Time

	// Tracks how many times the server has been automatically restarted since it was
	// last manually started.
	consecutiveRestarts int
}

// Returns the time of the last crash for this server instance.
func (cd *CrashHandler) LastCrashTime() time.Time {
	cd.mu.RLock()
	defer cd.mu.RUnlock()

	return cd.lastCrash
}

// Sets the last crash time for a server.
func (cd *CrashHandler) SetLastCrash(t time.Time) {
	cd.mu.Lock()
	cd.lastCrash = t
	cd.mu.Unlock()
}

// ConsecutiveRestarts returns the number of automatic restarts since the server was
// last manually started.
func (cd *CrashHandler) ConsecutiveRestarts() int {
	cd.mu.RLock()
	defer cd.mu.RUnlock()

	return cd.consecutiveRestarts
}

// IncrementConsecutiveRestarts increments the automatic restart counter for a server.
func (cd *CrashHandler) IncrementConsecutiveRestarts() {
	cd.mu.Lock()
	cd.consecutiveRestarts++
	cd.mu.Unlock()
}

// resetOutsideWindow clears the automatic restart counter when the last crash
// happened more than window seconds before now. A window of 0 never resets it.
func (cd *CrashHandler) resetOutsideWindow(window int, now time.Time) {
	if window <= 0 {
		return
	}
	cd.mu.Lock()
	defer cd.mu.Unlock()
	if !cd.lastCrash.IsZero() && now.Sub(cd.lastCrash) > time.Duration(window)*time.Second {
		cd.consecutiveRestarts = 0
	}
}

// ResetConsecutiveRestarts clears the automatic restart counter for a server.
func (cd *CrashHandler) ResetConsecutiveRestarts() {
	cd.mu.Lock()
	cd.consecutiveRestarts = 0
	cd.mu.Unlock()
}

// Looks at the environment exit state to determine if the process exited cleanly or
// if it was the result of an event that we should try to recover from.
//
// This function assumes it is called under circumstances where a crash is suspected
// of occurring. It will not do anything to determine if it was actually a crash, just
// look at the exit state and check if it meets the criteria of being called a crash
// by Wings.
//
// If the server is determined to have crashed, the process will be restarted and the
// counter for the server will be incremented.
func (s *Server) handleServerCrash() error {
	// No point in doing anything here if the server isn't currently offline, there
	// is no reason to do a crash detection event. If the server crash detection is
	// disabled we want to skip anything after this as well.
	crashDetection := s.Config().CrashDetection()
	if s.Environment.State() != environment.ProcessOfflineState || !crashDetection {
		if !crashDetection {
			s.Log().Debug("server triggered crash detection but handler is disabled for server process")
			s.PublishConsoleOutputFromDaemon("Aborting automatic restart, crash detection is disabled for this instance.")
		}

		return nil
	}

	exitCode, oomKilled, err := s.Environment.ExitState()
	if err != nil {
		return errors.Wrap(err, "failed to get exit state for server process")
	}

	// If the system is not configured to detect a clean exit code as a crash, and the
	// crash is not the result of the program running out of memory, do nothing.
	if exitCode == 0 && !oomKilled && !config.Get().System.CrashDetection.DetectCleanExitAsCrash {
		s.Log().Debug("server exited with successful exit code; system is configured to not detect this as a crash")
		return nil
	}

	// Get the last lines from the output before the crash so we can log it
	logs, err := s.Environment.Readlog(config.Get().System.CrashActivityLogLines)
	if err != nil {
		log.WithField("server_id", s.ID()).Warn("Faild to get the last lines out of the console for the activity logs")
	}

	s.PublishConsoleOutputFromDaemon("---------- Detected server process in a crashed state! ----------")
	s.PublishConsoleOutputFromDaemon(fmt.Sprintf("Exit code: %d", exitCode))
	s.PublishConsoleOutputFromDaemon(fmt.Sprintf("Out of memory: %t", oomKilled))

	c := s.crasher.LastCrashTime()
	limits := s.Config().crashLimits()
	timeout := limits.cooldown
	maxRestarts := limits.maxRestarts

	// Restarts are only counted within the policy window: a server that ran
	// for longer than the window since its last crash starts counting again.
	s.crasher.resetOutsideWindow(limits.window, time.Now())

	// If the last crash time was within the last `timeout` seconds we do not want to perform
	// an automatic reboot of the process. Return an error that can be handled.
	//
	// If timeout is set to 0, always reboot the server (this is probably a terrible idea, but some people want it)
	if timeout != 0 && !c.IsZero() && c.Add(time.Second*time.Duration(timeout)).After(time.Now()) {
		s.PublishConsoleOutputFromDaemon("Aborting automatic restart, last crash occurred less than " + strconv.Itoa(timeout) + " seconds ago.")
		return &crashTooFrequent{}
	}

	if maxRestarts > 0 && s.crasher.ConsecutiveRestarts() >= maxRestarts {
		s.PublishConsoleOutputFromDaemon("Aborting automatic restart, maximum automatic restart limit of " + strconv.Itoa(maxRestarts) + " has been reached.")
		return &crashMaxRestartsReached{limit: maxRestarts}
	}

	// A concurrent stop/restart already owns the power lock. Starting here would only
	// fail with "failed to acquire exclusive lock" and flood the logs — the in-flight
	// action is responsible for bringing the process back if needed.
	if s.ExecutingPowerAction() {
		s.PublishConsoleOutputFromDaemon("Aborting automatic restart, another power action is already in progress.")
		s.Log().Info("skipping crash auto-restart; power action already in progress")
		return nil
	}

	// Log that the server has crashed
	s.SaveActivity(s.NewRequestActivity("", "127.0.0.1"), ActivityServerCrashed, models.ActivityMeta{
		"exit_code":      exitCode,
		"oomkilled":      oomKilled,
		"logs":           logs,
		"auto_restarted": true,
	})

	s.crasher.SetLastCrash(time.Now())
	s.crasher.IncrementConsecutiveRestarts()

	return errors.Wrap(s.handlePowerAction(PowerActionStart, true), "failed to start server after crash detection")
}
