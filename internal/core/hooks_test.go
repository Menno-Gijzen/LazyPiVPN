package core

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

// useDev makes the VPN live on interface dev with ipLine as its address line,
// with all hooks for dev present and none for tun0.
func useDev(r map[string]sys.FakeResp, dev, ipLine string) {
	r["ip -4 -o addr show"] = sys.FakeResp{Out: []byte("2: eth0    inet 192.0.2.10/24 scope global eth0\n" + ipLine)}
	for _, k := range []string{"-C FORWARD -i %s -j LAZYPIVPN", "-C DOCKER-USER -i %s -j LAZYPIVPN", "-C INPUT -i %s -j LAZYPIVPN-IN"} {
		r["iptables -w "+strings.ReplaceAll(k, "%s", "tun0")] = absent()
		r["iptables -w "+strings.ReplaceAll(k, "%s", dev)] = ok()
	}
}

// The interface is the one that holds the server's VPN IP, whatever its name.
func TestDev_FoundByServerIP(t *testing.T) {
	for dev, line := range map[string]string{
		"tun1": "3: tun0    inet 10.99.0.1/24 scope global tun0\n4: tun1    inet 10.8.0.1/24 scope global tun1\n",
		"ovpn": "3: ovpn    inet 10.8.0.1 peer 10.8.0.2/32 scope global ovpn\n", // topology net30
	} {
		e := newEnv(t, func(_ string, r map[string]sys.FakeResp) { useDev(r, dev, line) })
		s := e.snapshot(t)
		if !s.Hooks.Forward || !s.Hooks.Input {
			t.Errorf("%s: hooks checked on another interface: %+v", dev, s.Hooks)
		}
		w := repairWarnings(s) // rules.v4 still hooks tun0
		if len(w) != 1 || !strings.Contains(w[0], "tun0") || !strings.Contains(w[0], dev) {
			t.Fatalf("%s: warnings %q", dev, w)
		}
		p, err := e.svc.PlanRepairHooks()
		if err != nil {
			t.Fatal(err)
		}
		allowCommands(e, p)
		if _, err := e.svc.Apply(context.Background(), p); err != nil {
			t.Fatal(err)
		}
		if r := e.read(t, rulesV4Path); !strings.Contains(r, "-I FORWARD 1 -i "+dev+" -j LAZYPIVPN\n") {
			t.Errorf("%s not hooked in rules.v4", dev)
		}
		if w := repairWarnings(e.snapshot(t)); len(w) != 0 {
			t.Errorf("%s: still warns %q", dev, w)
		}
	}
}

// While OpenVPN is stopped the interface is gone: trust the saved rules.
func TestDev_StoppedServerKeepsSavedInterface(t *testing.T) {
	e := newEnv(t, func(_ string, r map[string]sys.FakeResp) { useDev(r, "ovpn", "") })
	rules := strings.ReplaceAll(e.read(t, rulesV4Path), "1 -i tun0 -j LAZYPIVPN", "1 -i ovpn -j LAZYPIVPN")
	if err := e.fsys.WriteFile(rulesV4Path, []byte(rules), 0o640); err != nil {
		t.Fatal(err)
	}
	s := e.snapshot(t)
	if w := repairWarnings(s); len(w) != 0 || !s.Hooks.Forward {
		t.Fatalf("warnings %q hooks %+v", w, s.Hooks)
	}
}

const ownJumps = "-A FORWARD -i tun0 -j LAZYPIVPN\n-A INPUT -i tun0 -j LAZYPIVPN-IN\n"

func filterEnv(t *testing.T, rules string) *env {
	return newEnv(t, func(_ string, r map[string]sys.FakeResp) {
		r["iptables -w -S"] = sys.FakeResp{Out: []byte("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n" + rules)}
	})
}

func TestHookOrder_BypassWarnsAndMoves(t *testing.T) {
	e := filterEnv(t, "-A FORWARD -i tun0 -j ACCEPT\n"+ownJumps)
	w := repairWarnings(e.snapshot(t))
	if len(w) != 1 || !strings.Contains(w[0], "FORWARD") || strings.Contains(w[0], "INPUT") {
		t.Fatalf("warnings %q", w)
	}
	p, err := e.svc.PlanRepairHooks()
	if err != nil {
		t.Fatal(err)
	}
	var move string
	for _, c := range p.Changes {
		if strings.Contains(c.Content, "-D FORWARD") {
			move = c.Content
		}
	}
	// one transaction: there is never a moment without the jump
	if move != "*filter\n-D FORWARD -i tun0 -j LAZYPIVPN\n-I FORWARD 1 -i tun0 -j LAZYPIVPN\nCOMMIT\n" {
		t.Fatalf("move %q in\n%s", move, summaries(p))
	}
}

func TestHookOrder_FirstIsFine(t *testing.T) {
	if w := repairWarnings(filterEnv(t, ownJumps+"-A FORWARD -i tun0 -j ACCEPT\n").snapshot(t)); len(w) != 0 {
		t.Fatalf("%q", w)
	}
}

func TestHookOrder_CheckFailureIsReported(t *testing.T) {
	e := newEnv(t, func(_ string, r map[string]sys.FakeResp) {
		r["iptables -w -S"] = sys.FakeResp{Err: &sys.ExitError{Code: 4}}
	})
	s := e.snapshot(t)
	if !strings.Contains(strings.Join(s.Warnings, "\n"), "cannot check the order of the firewall hooks") {
		t.Fatalf("%q", s.Warnings)
	}
	if _, err := e.svc.PlanEditAccess("guest-tablet", model.Access{}); err != nil {
		t.Errorf("plans blocked: %v", err)
	}
}

// If the add stops after pivpn made the profile, the error must say that the
// profile exists without limits.
func TestAddLimited_FailureAfterPivpnSaysFullAccess(t *testing.T) {
	for _, pivpnFails := range []bool{false, true} {
		e := newEnv(t, nil)
		e.snapshot(t)
		p, err := e.svc.PlanAddLimited("carol-pad", 30, "", netip.Addr{}, []model.Target{tgt("192.0.2.20", "")})
		if err != nil {
			t.Fatal(err)
		}
		allowCommands(e, p)
		for i := range p.Changes {
			if p.Changes[i].Kind == "write" && strings.Contains(p.Changes[i].Path, "/ccd/") {
				p.Changes[i].Kind = "broken" // stands in for a failing write
			}
			if pivpnFails && p.Changes[i].Kind == "command" && p.Changes[i].Args[0] == "pivpn" {
				e.fake.Responses[strings.Join(p.Changes[i].Args, " ")] = sys.FakeResp{Err: errors.New("no pivpn")}
			}
		}
		_, err = e.svc.Apply(context.Background(), p)
		if err == nil {
			t.Fatal("no error")
		}
		if got := strings.Contains(err.Error(), "full access"); got == pivpnFails {
			t.Errorf("pivpnFails=%v: %v", pivpnFails, err)
		}
	}
}
