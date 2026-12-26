package networkmanager

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
)

func (execCommandRunner) RunWithInput(ctx context.Context, name string, input []byte, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	if err != nil {
		return output, fmt.Errorf("%s %v failed: %w: %s", name, args, err, string(output))
	}
	if len(output) > maxCommandOutput {
		return nil, fmt.Errorf("%s output exceeds %d bytes", name, maxCommandOutput)
	}
	return output, nil
}
