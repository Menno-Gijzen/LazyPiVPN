package sys

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// Runner executes external commands.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs real commands, returning combined output.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// FakeResp is a canned response for FakeRunner.
type FakeResp struct {
	Out []byte
	Err error
}

// FakeRunner returns canned responses keyed by the space-joined command line
// and records every call. Unknown commands return an error.
type FakeRunner struct {
	Responses map[string]FakeResp
	Calls     [][]string
}

func (f *FakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	f.Calls = append(f.Calls, call)
	key := strings.Join(call, " ")
	r, ok := f.Responses[key]
	if !ok {
		return nil, fmt.Errorf("fakerunner: no response for %q", key)
	}
	return r.Out, r.Err
}

// DryRunner records calls and never executes anything.
type DryRunner struct{ Calls [][]string }

func (d *DryRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	d.Calls = append(d.Calls, append([]string{name}, args...))
	return []byte{}, nil
}
