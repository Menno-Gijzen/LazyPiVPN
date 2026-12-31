package sys

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// FixtureRunner backs `--fixture` demo mode. Read-only probes get canned
// answers (journal from <Dir>/journal.txt); every mutating command is
// recorded in Calls/Stdins and never executed.
type FixtureRunner struct {
	mu     sync.Mutex
	Dir    string
	Calls  [][]string
	Stdins []string
}

const fixtureAddrs = "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n" +
	"3: tun0    inet 10.8.0.1/24 scope global tun0\n"

func (f *FixtureRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return f.RunStdin(ctx, "", name, args...)
}

func (f *FixtureRunner) RunStdin(_ context.Context, stdin string, name string, args ...string) ([]byte, error) {
	switch name {
	case "journalctl":
		b, err := os.ReadFile(filepath.Join(f.Dir, "journal.txt"))
		if err != nil {
			return []byte{}, nil
		}
		return b, nil
	case "systemctl":
		if len(args) > 0 && args[0] == "is-active" {
			return []byte("active\n"), nil
		}
	case "ip":
		return []byte(fixtureAddrs), nil
	case "iptables":
		if readOnlyIptables(args) {
			return []byte{}, nil
		}
	case "pivpn": // pivpn revoke -y <name>
		if len(args) == 3 && args[0] == "revoke" {
			if err := f.revoke(args[2]); err != nil {
				return nil, err
			}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, append([]string{name}, args...))
	f.Stdins = append(f.Stdins, stdin)
	return []byte{}, nil
}

// revoke marks name's certificate revoked in the copied easy-rsa index, so the
// check after a revoke passes in the demo too.
func (f *FixtureRunner) revoke(name string) error {
	p := filepath.Join(f.Dir, "etc/openvpn/easy-rsa/pki/index.txt")
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		c := strings.Split(l, "\t")
		if len(c) == 6 && c[0] == "V" && c[5] == "/CN="+name {
			c[0], c[2] = "R", time.Now().UTC().Format("060102150405Z")
			lines[i] = strings.Join(c, "\t")
		}
	}
	return os.WriteFile(p, []byte(strings.Join(lines, "\n")), 0o600)
}

// readOnlyIptables reports whether args only list (-S) or check (-C).
func readOnlyIptables(args []string) bool {
	for _, a := range args {
		if a == "-S" || a == "-C" || strings.HasPrefix(a, "--list") {
			return true
		}
	}
	return false
}
