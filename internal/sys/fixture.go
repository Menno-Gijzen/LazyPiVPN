package sys

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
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
	Now    func() time.Time // nil = time.Now
	Calls  [][]string
	Stdins []string
}

const (
	fixtureIndex  = "etc/openvpn/easy-rsa/pki/index.txt"
	fixtureOvpns  = "home/pi/ovpns"
	indexTimeForm = "060102150405Z"
)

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
	case "pivpn":
		switch {
		case len(args) == 3 && args[0] == "revoke": // revoke -y <name>
			if err := f.revoke(args[2]); err != nil {
				return nil, err
			}
		case (len(args) == 6 || len(args) == 5) && args[0] == "add": // add -n <name> [nopass] -d <days>
			if err := f.add(args[2], args[len(args)-1]); err != nil {
				return nil, err
			}
		case len(args) == 4 && args[0] == "add": // add -o -n <name>
			if err := f.writeOvpn(args[3]); err != nil {
				return nil, err
			}
		}
	case "install": // install <options> <source> <destination>
		if len(args) >= 2 {
			b, err := os.ReadFile(filepath.Join(f.Dir, args[len(args)-2]))
			if err != nil {
				return nil, err
			}
			if err := os.WriteFile(filepath.Join(f.Dir, args[len(args)-1]), b, 0o600); err != nil {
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

func (f *FixtureRunner) now() time.Time {
	if f.Now != nil {
		return f.Now().UTC()
	}
	return time.Now().UTC()
}

// add puts a valid certificate for name in the copied easy-rsa index and a
// placeholder .ovpn next to the others, so a new profile shows up in the demo.
func (f *FixtureRunner) add(name, days string) error {
	n, err := strconv.Atoi(days)
	if err != nil {
		return err
	}
	p := filepath.Join(f.Dir, fixtureIndex)
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	expires := f.now().AddDate(0, 0, n).Format(indexTimeForm)
	lines = append(lines, fmt.Sprintf("V\t%s\t\t%06X\tunknown\t/CN=%s", expires, 0x0B0000+len(lines), name))
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	return f.writeOvpn(name)
}

// writeOvpn puts a placeholder .ovpn in both places where pivpn leaves one.
func (f *FixtureRunner) writeOvpn(name string) error {
	for _, d := range []string{fixtureOvpns, filepath.Dir(fixtureIndex)} {
		dir := filepath.Join(f.Dir, d)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name+".ovpn"), []byte("# demo profile, not a real config\n"), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// revoke marks name's certificate revoked in the copied easy-rsa index, so the
// check after a revoke passes in the demo too.
func (f *FixtureRunner) revoke(name string) error {
	p := filepath.Join(f.Dir, fixtureIndex)
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		c := strings.Split(l, "\t")
		if len(c) == 6 && c[0] == "V" && c[5] == "/CN="+name {
			c[0], c[2] = "R", f.now().Format(indexTimeForm)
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
