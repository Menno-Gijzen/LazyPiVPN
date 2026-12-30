package sys

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// Runner executes external commands.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	// RunStdin is Run with stdin fed to the command.
	RunStdin(ctx context.Context, stdin string, name string, args ...string) ([]byte, error)
}

// ExitError is a command that ran and exited non-zero. ExecRunner reports
// *exec.ExitError for the same condition; fakes use this type. Use IsExit to
// test for either.
type ExitError struct{ Code int }

func (e *ExitError) Error() string { return "exit status " + strconv.Itoa(e.Code) }

// ExitCode returns the exit status if err means the command ran and exited
// (or was killed by a signal: code -1). ok is false for start failures.
func ExitCode(err error) (code int, ok bool) {
	var ee *exec.ExitError
	var fe *ExitError
	switch {
	case errors.As(err, &ee):
		return ee.ExitCode(), true
	case errors.As(err, &fe):
		return fe.Code, true
	}
	return 0, false
}

// IsExit reports whether err means "the command ran and exited non-zero", as
// opposed to failing to start (binary missing, context cancelled, ...).
func IsExit(err error) bool {
	var ee *exec.ExitError
	var fe *ExitError
	return errors.As(err, &ee) || errors.As(err, &fe)
}

// ExecRunner runs real commands, returning combined output. Each command
// runs in its own process group, so a terminal hang-up or ^C (sent to the
// terminal's foreground group) never reaches pivpn or iptables mid-run.
type ExecRunner struct{}

func command(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return command(ctx, name, args...).CombinedOutput()
}

func (ExecRunner) RunStdin(ctx context.Context, stdin string, name string, args ...string) ([]byte, error) {
	cmd := command(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd.CombinedOutput()
}

// FakeResp is a canned response for FakeRunner.
type FakeResp struct {
	Out []byte
	Err error
}

// FakeRunner returns canned responses keyed by the space-joined command line
// and records every call. Unknown commands return an error. Stdins is
// parallel to Calls ("" for calls without stdin); stdin is not part of the key.
type FakeRunner struct {
	Responses map[string]FakeResp
	Calls     [][]string
	Stdins    []string
}

func (f *FakeRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return f.RunStdin(ctx, "", name, args...)
}

func (f *FakeRunner) RunStdin(_ context.Context, stdin string, name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	f.Calls = append(f.Calls, call)
	f.Stdins = append(f.Stdins, stdin)
	key := strings.Join(call, " ")
	r, ok := f.Responses[key]
	if !ok {
		return nil, fmt.Errorf("fakerunner: no response for %q", key)
	}
	return r.Out, r.Err
}

// DryRunner records calls and never executes anything.
type DryRunner struct {
	Calls  [][]string
	Stdins []string
}

func (d *DryRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return d.RunStdin(ctx, "", name, args...)
}

func (d *DryRunner) RunStdin(_ context.Context, stdin string, name string, args ...string) ([]byte, error) {
	d.Calls = append(d.Calls, append([]string{name}, args...))
	d.Stdins = append(d.Stdins, stdin)
	return []byte{}, nil
}
