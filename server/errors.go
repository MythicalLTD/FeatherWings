package server

import (
	"emperror.dev/errors"
)

var (
	ErrIsRunning            = errors.New("server is running")
	ErrSuspended            = errors.New("server is currently in a suspended state")
	ErrServerIsInstalling   = errors.New("server is currently installing")
	ErrServerIsTransferring = errors.New("server is currently being transferred")
	ErrServerIsRestoring    = errors.New("server is currently being restored")
	// ErrBandwidthQuotaExceeded is returned when a server whose transfer quota is
	// used up is started and the quota action is to keep it stopped.
	ErrBandwidthQuotaExceeded = errors.New("server has used its network transfer quota for this period")
	// ErrLifecycleBusy is returned when an installation, transfer or restore is
	// requested while one of them is already running for the server.
	ErrLifecycleBusy = errors.New("another installation, transfer or restore is already in progress for this server")
)

type crashTooFrequent struct{}

func (e *crashTooFrequent) Error() string {
	return "server has crashed too soon after the last detected crash"
}

func IsTooFrequentCrashError(err error) bool {
	_, ok := err.(*crashTooFrequent)

	return ok
}

type crashMaxRestartsReached struct {
	limit int
}

func (e *crashMaxRestartsReached) Error() string {
	return "server has reached the maximum number of automatic restarts"
}

func IsMaxRestartsCrashError(err error) bool {
	_, ok := err.(*crashMaxRestartsReached)

	return ok
}

type serverDoesNotExist struct{}

func (e *serverDoesNotExist) Error() string {
	return "server does not exist on remote system"
}

func IsServerDoesNotExistError(err error) bool {
	_, ok := err.(*serverDoesNotExist)

	return ok
}
