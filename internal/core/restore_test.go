package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

const (
	pkiDir     = "/etc/openvpn/easy-rsa/pki/"
	guestOvpn  = "/home/pi/ovpns/guest-tablet.ovpn"
	defaultTxt = "client\nremote vpn.example.com 1194\n"
	copyCmd    = "install -T -m 640 -o pi -g pi " + pkiDir + "guest-tablet.ovpn " + guestOvpn
	remakeCmd  = "pivpn add -o -n guest-tablet"
)

// restoreEnv is a server where guest-tablet (limited, 10.8.0.6) has no .ovpn;
// files are added to its PKI directory.
func restoreEnv(t *testing.T, files map[string]string) *env {
	t.Helper()
	e := newEnv(t, func(root string, _ map[string]sys.FakeResp) {
		for n, c := range files {
			p := filepath.Join(root, pkiDir, n)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	})
	e.snapshot(t)
	return e
}

func commands(p model.Plan) []string {
	var l []string
	for _, c := range p.Changes {
		if c.Kind == "command" {
			l = append(l, strings.Join(c.Args, " "))
		}
	}
	return l
}

func TestPlanRestoreOvpn_CopiesKeptFile(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"current":               {"Default.txt": defaultTxt, "guest-tablet.ovpn": defaultTxt + "<key>SECRET</key>\n"},
		"no template":           {"guest-tablet.ovpn": "<key>SECRET</key>\n"},
		"empty template":        {"Default.txt": "", "guest-tablet.ovpn": "<key>SECRET</key>\n"},
		"no cert or key needed": {"Default.txt": defaultTxt, "guest-tablet.ovpn": defaultTxt},
	} {
		t.Run(name, func(t *testing.T) {
			e := restoreEnv(t, files)
			p, err := e.svc.PlanRestoreOvpn("guest-tablet")
			if err != nil {
				t.Fatal(err)
			}
			if got := commands(p); len(p.Changes) != 1 || len(got) != 1 || got[0] != copyCmd {
				t.Fatalf("changes:\n%s\ncommands: %q", summaries(p), got)
			}
			if c := p.Changes[0]; strings.Contains(c.Content+c.Summary, "SECRET") {
				t.Error("the private key is in the plan")
			}
		})
	}
}

func remakeFiles() map[string]string {
	return map[string]string{
		"Default.txt": defaultTxt, "issued/guest-tablet.crt": "c", "private/guest-tablet.key": "k",
	}
}

func TestPlanRestoreOvpn_RemakeKeepsVPNIP(t *testing.T) {
	outdated := remakeFiles()
	outdated["guest-tablet.ovpn"] = "client\nremote old.example.com 1194\n<key>k</key>\n"
	for name, files := range map[string]map[string]string{"no copy": remakeFiles(), "outdated copy": outdated} {
		t.Run(name, func(t *testing.T) {
			e := restoreEnv(t, files)
			before := e.read(t, guestCCD)
			p, err := e.svc.PlanRestoreOvpn("guest-tablet")
			if err != nil {
				t.Fatal(err)
			}
			if got := commands(p); len(got) != 2 || got[0] != remakeCmd || got[1] != "test -s "+guestOvpn {
				t.Fatalf("commands: %q", got)
			}
			// the ccd file must be back before anything else can fail
			if c := p.Changes[1]; c.Kind != "write" || c.Path != guestCCD || c.Content != before {
				t.Fatalf("step 2 = %+v", c)
			}
			allowCommands(e, p)
			if _, err := e.svc.Apply(context.Background(), p); err != nil {
				t.Fatal(err)
			}
			if got := e.read(t, guestCCD); got != before {
				t.Errorf("ccd:\n%s", got)
			}
		})
	}
}

func TestPlanRestoreOvpn_RemakeWithoutCCD(t *testing.T) {
	e := restoreEnv(t, remakeFiles())
	if err := e.fsys.Remove(guestCCD); err != nil {
		t.Fatal(err)
	}
	p, err := e.svc.PlanRestoreOvpn("guest-tablet")
	if err != nil {
		t.Fatal(err)
	}
	if c := p.Changes[1]; c.Kind != "delete" || c.Path != guestCCD {
		t.Fatalf("step 2 = %+v", c)
	}
}

func TestPlanRestoreOvpn_StaleCCDRefused(t *testing.T) {
	e := restoreEnv(t, remakeFiles())
	p, err := e.svc.PlanRestoreOvpn("guest-tablet")
	if err != nil {
		t.Fatal(err)
	}
	allowCommands(e, p)
	if err := e.fsys.WriteFile(guestCCD, []byte("ifconfig-push 10.8.0.7 255.255.255.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.Apply(context.Background(), p); err == nil || n != 0 {
		t.Fatalf("done=%d err=%v", n, err)
	}
}

func TestPlanRestoreOvpn_Refuses(t *testing.T) {
	noKey := remakeFiles()
	delete(noKey, "private/guest-tablet.key")
	e := restoreEnv(t, noKey)
	for name, want := range map[string]string{
		"guest-tablet": "private/guest-tablet.key",
		"alice-phone":  "already",
		"bob-laptop":   "revoked",
		"nobody":       "no profile",
		"../x":         "invalid",
	} {
		if _, err := e.svc.PlanRestoreOvpn(name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", name, err, want)
		}
	}
	e = restoreEnv(t, remakeFiles())
	e.now = testNow.AddDate(10, 0, 0)
	if _, err := e.svc.PlanRestoreOvpn("guest-tablet"); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired: err = %v", err)
	}
}

// remakeRunner acts like "pivpn add -o": it appends a new VPN IP to the ccd
// file, and then fails or is cancelled.
type remakeRunner struct {
	sys.Runner
	after func() error
}

func (r remakeRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if strings.Join(append([]string{name}, args...), " ") == remakeCmd {
		return nil, r.after()
	}
	return r.Runner.Run(ctx, name, args...)
}

func TestPlanRestoreOvpn_FailedRemakeKeepsVPNIP(t *testing.T) {
	for _, how := range []string{"fails", "cancelled", "both"} {
		t.Run(how, func(t *testing.T) {
			e := restoreEnv(t, remakeFiles())
			before := e.read(t, guestCCD)
			p, err := e.svc.PlanRestoreOvpn("guest-tablet")
			if err != nil {
				t.Fatal(err)
			}
			allowCommands(e, p)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			e.svc.r = remakeRunner{e.svc.r, func() error {
				if err := e.fsys.WriteFile(guestCCD, []byte(before+"ifconfig-push 10.8.0.9 255.255.255.0\n"), 0o644); err != nil {
					return err
				}
				if how != "fails" {
					cancel()
				}
				if how != "cancelled" {
					return errors.New("pivpn broke")
				}
				return nil
			}}
			if _, err := e.svc.Apply(ctx, p); err == nil {
				t.Error("the failure is not reported")
			}
			if got := e.read(t, guestCCD); got != before {
				t.Errorf("the limits miss the device, ccd:\n%s", got)
			}
		})
	}
}
