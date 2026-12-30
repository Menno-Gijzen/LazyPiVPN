package core

import (
	"net/netip"
	"strings"
	"testing"

	"lazypivpn/internal/sys"
)

func TestValidateName(t *testing.T) {
	existing := snapProfiles("alice-phone", "bob-laptop")
	for _, bad := range []string{"", " ", "a b", "../x", "-x", ".x", "a/b", "a\nb", "alice-phone", "bob-laptop", "ALICE-PHONE",
		strings.Repeat("a", 65), "x;rm", "$(x)"} {
		if err := ValidateName(bad, existing); err == nil {
			t.Errorf("ValidateName(%q) accepted", bad)
		}
	}
	for _, good := range []string{"alice-phone2", "bob.laptop", "x@home", "A", strings.Repeat("a", 64), "9lives_x"} {
		if err := ValidateName(good, existing); err != nil {
			t.Errorf("ValidateName(%q): %v", good, err)
		}
	}
}

func TestSnapshot_MergesSources(t *testing.T) {
	e := newEnv(t, nil)
	s := e.snapshot(t)
	if !s.Server.Running || s.Server.Backend != "pivpn" || s.Server.Port != 1194 || s.Server.Dev != "tun" {
		t.Fatalf("server %+v", s.Server)
	}
	by := map[string]int{}
	for i, p := range s.Profiles {
		by[p.Name] = i
	}
	if len(s.Profiles) != 3 {
		t.Fatalf("profiles %+v", s.Profiles)
	}
	a := s.Profiles[by["alice-phone"]]
	if a.Revoked || a.Session == nil || a.Session.RealAddr != "198.51.100.7:51172" || a.VPNIP != netip.MustParseAddr("10.8.0.2") {
		t.Errorf("alice %+v", a)
	}
	if a.OvpnPath != "/home/pi/ovpns/alice-phone.ovpn" || a.Access.Limited {
		t.Errorf("alice ovpn/access %+v", a)
	}
	b := s.Profiles[by["bob-laptop"]]
	if !b.Revoked || b.Session != nil || b.OvpnPath != "" {
		t.Errorf("bob %+v", b)
	}
	g := s.Profiles[by["guest-tablet"]]
	if !g.Access.Limited || len(g.Access.Targets) != 1 || g.VPNIP != netip.MustParseAddr("10.8.0.6") || g.OvpnPath != "" {
		t.Errorf("guest %+v", g)
	}
	if !a.LastSeenKnown || a.LastSeen.IsZero() || s.OldestLog.IsZero() || len(s.Log) == 0 {
		t.Errorf("journal merge: %+v oldest=%v", a, s.OldestLog)
	}
	if g.LastSeenKnown {
		t.Errorf("guest has no journal events")
	}
	if !s.Hooks.Forward || !s.Hooks.Input || !s.Hooks.DockerUser {
		t.Errorf("hooks %+v", s.Hooks)
	}
	if len(s.Warnings) != 0 {
		t.Errorf("warnings %v", s.Warnings)
	}
}

func TestSnapshot_MissingStatusAndJournal(t *testing.T) {
	e := newEnv(t, func(root string, resp map[string]sys.FakeResp) {
		resp[journalCmd] = sys.FakeResp{Err: &sys.ExitError{Code: 1}}
	})
	if err := e.fsys.Remove("/var/log/openvpn-status.log"); err != nil {
		t.Fatal(err)
	}
	s := e.snapshot(t)
	if len(s.Warnings) < 2 {
		t.Fatalf("want warnings for status and journal, got %v", s.Warnings)
	}
	for _, p := range s.Profiles {
		if p.LastSeenKnown || p.Session != nil {
			t.Errorf("%s: %+v", p.Name, p)
		}
	}
	if !s.OldestLog.IsZero() {
		t.Error("oldest log should be zero")
	}
}

func TestSnapshot_BadStatusRowIsWarning(t *testing.T) {
	e := newEnv(t, nil)
	st := e.read(t, "/var/log/openvpn-status.log")
	st = strings.Replace(st, "CLIENT_LIST\tbob-laptop\t198.51.100.9:40022\t10.8.0.3\t\t1000", "CLIENT_LIST\tbob-laptop\t198.51.100.9:40022\t10.8.0.3\t\tNaN", 1)
	if err := e.fsys.WriteFile("/var/log/openvpn-status.log", []byte(st), 0o644); err != nil {
		t.Fatal(err)
	}
	s := e.snapshot(t)
	if len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "status") {
		t.Fatalf("warnings %v", s.Warnings)
	}
	for _, p := range s.Profiles {
		if p.Name == "alice-phone" && p.Session == nil {
			t.Error("good row lost")
		}
	}
}

func TestSnapshot_ConfigWarnings(t *testing.T) {
	e := newEnv(t, nil)
	conf := e.read(t, "/etc/openvpn/server.conf") + "client-to-client\nserver-ipv6 fd00::/64\n"
	if err := e.fsys.WriteFile("/etc/openvpn/server.conf", []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	s := e.snapshot(t)
	var c2c, v6 bool
	for _, w := range s.Warnings {
		c2c = c2c || strings.Contains(w, "client-to-client")
		v6 = v6 || strings.Contains(w, "IPv6")
	}
	if !c2c || !v6 {
		t.Fatalf("warnings %v", s.Warnings)
	}
}

func TestSnapshot_MissingHooksReported(t *testing.T) {
	e := newEnv(t, func(_ string, r map[string]sys.FakeResp) {
		r["iptables -w -C FORWARD -i tun0 -j LAZYPIVPN"] = absent()
		r["iptables -w -C DOCKER-USER -i tun0 -j LAZYPIVPN"] = absent()
	})
	s := e.snapshot(t)
	if s.Hooks.Forward || s.Hooks.DockerUser || !s.Hooks.Input {
		t.Fatalf("hooks %+v", s.Hooks)
	}
	found := false
	for _, w := range s.Warnings {
		found = found || strings.Contains(w, "hook")
	}
	if !found {
		t.Fatalf("no hook warning: %v", s.Warnings)
	}
	p, err := e.svc.PlanRepairHooks()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summaries(p), "FORWARD") || !strings.Contains(summaries(p), "DOCKER-USER") || strings.Contains(summaries(p), "INPUT") {
		t.Fatalf("repair plan:\n%s", summaries(p))
	}
}
