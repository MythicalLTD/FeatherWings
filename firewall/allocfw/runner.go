package allocfw

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"time"

	"emperror.dev/errors"
)

// Runner executes host commands. It is an interface so tests can replay the
// commands against a fake firewall.
type Runner interface {
	LookPath(name string) (string, error)
	Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
}

// commandTimeout limits every single firewall command.
const commandTimeout = 15 * time.Second

type execRunner struct{}

// ExecRunner runs commands on the host.
func ExecRunner() Runner { return execRunner{} }

func (execRunner) LookPath(name string) (string, error) { return exec.LookPath(name) }

func (execRunner) Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if ctx.Err() != nil {
			return stdout.Bytes(), errors.Wrapf(ctx.Err(), "%s timed out", name)
		}
		if msg != "" {
			return stdout.Bytes(), errors.Errorf("%s %s: %s", name, strings.Join(args, " "), msg)
		}
		return stdout.Bytes(), errors.Wrapf(err, "%s %s", name, strings.Join(args, " "))
	}
	return stdout.Bytes(), nil
}
