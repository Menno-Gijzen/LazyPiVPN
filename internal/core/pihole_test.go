package core

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

const (
	namesFile = "/etc/pivpn/hosts.openvpn"
	reloadCmd = "killall -SIGHUP pihole-FTL"
	// two names that must never be touched
	otherNames = "# mine\n10.8.0.99 guest-tablet.pivpn.lan\n10.8.0.98 my-guest-tablet.pivpn\n"
)

func piholeEnv(t *testing.T, names string) *env {
	t.Helper()
	e := newEnv(t, func(root string, _ map[string]sys.FakeResp) {
		for p, c := range map[string]string{
			namesFile: names, pkiDir + "issued/guest-tablet.crt": "c", pkiDir + "private/guest-tablet.key": "k",
		} {
			p = filepath.Join(root, p)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	})
	e.snapshot(t)
	return e
}

// checkNames expects p to end with writing want and reloading Pi-hole.
func checkNames(t *testing.T, e *env, p model.Plan, want string) {
	t.Helper()
	n := len(p.Changes)
	w, r := p.Changes[n-2], p.Changes[n-1]
	if w.Kind != "write" || w.Path != namesFile || w.Content != want {
		t.Errorf("write = %+v\nwant content:\n%s", w, want)
	}
	if strings.Join(r.Args, " ") != reloadCmd {
		t.Errorf("reload = %+v", r)
	}
	guarded := false
	for _, g := range p.Guards {
		guarded = guarded || g.Path == namesFile
	}
	if !guarded {
		t.Error("the names file has no guard")
	}
}

func TestPihole_Names(t *testing.T) {
	targets := []model.Target{tgt("192.0.2.30", "")}
	limited := model.Access{Limited: true, Targets: targets}
	for name, c := range map[string]struct {
		names string
		plan  func(s *Service) (model.Plan, error)
		want  string // "" = the plan leaves the names alone
	}{
		"add limited": {otherNames, func(s *Service) (model.Plan, error) {
			return s.PlanAddLimited("guest-2", 30, "", netip.MustParseAddr("10.8.0.50"), targets)
		}, otherNames + "10.8.0.50 guest-2.pivpn\n"},
		"edit, old address": {"10.8.0.3 guest-tablet.pivpn\n" + otherNames, func(s *Service) (model.Plan, error) {
			return s.PlanEditAccess("guest-tablet", limited)
		}, otherNames + "10.8.0.6 guest-tablet.pivpn\n"},
		"edit, right already": {"10.8.0.6 guest-tablet.pivpn\n" + otherNames, func(s *Service) (model.Plan, error) {
			return s.PlanEditAccess("guest-tablet", limited)
		}, ""},
		"restore": {"10.8.0.6 guest-tablet.pivpn\n" + otherNames, func(s *Service) (model.Plan, error) {
			return s.PlanRestoreOvpn("guest-tablet")
		}, otherNames + "10.8.0.6 guest-tablet.pivpn\n"},
		"revoke, old address": {"10.8.0.3 guest-tablet.pivpn\n" + otherNames, func(s *Service) (model.Plan, error) {
			return s.PlanRevoke("guest-tablet")
		}, otherNames},
		"revoke, no trailing newline": {"10.8.0.98 x.pivpn\n10.8.0.3 guest-tablet.pivpn", func(s *Service) (model.Plan, error) {
			return s.PlanRevoke("guest-tablet")
		}, "10.8.0.98 x.pivpn\n"},
	} {
		t.Run(name, func(t *testing.T) {
			e := piholeEnv(t, c.names)
			p, err := c.plan(e.svc)
			if err != nil {
				t.Fatal(err)
			}
			if c.want == "" {
				if strings.Contains(summaries(p), "Pi-hole") {
					t.Errorf("changes:\n%s", summaries(p))
				}
				return
			}
			checkNames(t, e, p, c.want)
		})
	}
}

func TestPihole_NoFileNoChanges(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	p, err := e.svc.PlanAddLimited("guest-2", 30, "", netip.Addr{}, []model.Target{tgt("192.0.2.30", "")})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(summaries(p), "Pi-hole") {
		t.Errorf("changes:\n%s", summaries(p))
	}
}

func TestPihole_ReloadErrors(t *testing.T) {
	for out, fails := range map[string]bool{
		"pihole-FTL: no process found\n":            false, // Pi-hole is stopped: it reads the file when it starts
		"pihole-FTL(12): Operation not permitted\n": true,
	} {
		e := piholeEnv(t, "")
		p, err := e.svc.PlanAddLimited("guest-2", 30, "", netip.Addr{}, []model.Target{tgt("192.0.2.30", "")})
		if err != nil {
			t.Fatal(err)
		}
		allowCommands(e, p)
		e.fake.Responses[reloadCmd] = sys.FakeResp{Out: []byte(out), Err: &sys.ExitError{Code: 1}}
		_, err = e.svc.Apply(context.Background(), p)
		if (err != nil) != fails {
			t.Errorf("%q: err = %v", out, err)
		}
		// everything before it is done: no alarm about the limits
		if err != nil && strings.Contains(err.Error(), "limits") {
			t.Errorf("wrong alarm: %v", err)
		}
	}
}
