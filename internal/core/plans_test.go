package core

import (
	"lazypivpn/internal/sys"
	"net/netip"
	"strings"
	"testing"

	"lazypivpn/internal/model"
)

func tgt(ip string, proto string, ports ...uint16) model.Target {
	return model.Target{IP: netip.MustParseAddr(ip), Proto: proto, Ports: ports, Label: "nas"}
}

func kinds(p model.Plan) []string {
	var k []string
	for _, c := range p.Changes {
		s := string(c.Kind)
		if c.Kind == "command" {
			s += ":" + c.Args[0]
			if c.Args[0] == "iptables" {
				s += ":" + strings.Join(c.Args[1:3], " ")
			}
		} else {
			s += ":" + c.Path
		}
		k = append(k, s)
	}
	return k
}

func TestPlanAddLimited_Order(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	p, err := e.svc.PlanAddLimited("guest-2", 1080, netip.Addr{}, []model.Target{
		tgt("192.0.2.30", "tcp", 80), tgt("192.0.2.30", "tcp", 443), tgt("192.0.2.31", ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	c := p.Changes
	if got := strings.Join(c[0].Args, " "); got != "pivpn add -n guest-2 nopass -d 1080" {
		t.Fatalf("first change %q", got)
	}
	want := []string{
		"command:pivpn",
		"write:/etc/openvpn/ccd/guest-2",
		"command:iptables-restore", // live
		// hooks: all present in the fixture, so none
		"write:/var/backups/lazypivpn/rules.v4.20261230-203000",
		"command:iptables-restore",
		"write:/etc/iptables/rules.v4",
	}
	if got := kinds(p); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("order:\n%s", strings.Join(got, "\n"))
	}
	ccd := c[1].Content
	if !strings.Contains(ccd, "ifconfig-push 10.8.0.3 255.255.255.0\n") || !strings.Contains(ccd, "push-remove redirect-gateway") {
		t.Errorf("ccd:\n%s", ccd)
	}
	if n := strings.Count(ccd, `push "route 192.0.2.30 255.255.255.255"`); n != 1 {
		t.Errorf("route .30 emitted %d times:\n%s", n, ccd)
	}
	live := c[2].Content
	if !strings.Contains(live, "10.8.0.3/32") || !strings.Contains(live, "10.8.0.6/32") {
		t.Errorf("live restore must hold ALL clients' rules:\n%s", live)
	}
	if !strings.Contains(c[5].Content, "# BEGIN lazypivpn") || !strings.Contains(c[5].Content, "10.8.0.3/32") {
		t.Error("persisted block missing new client")
	}
}

func TestPlanAddLimited_IncludesMissingHooks(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	e.svc.last.hooks.Forward = false
	p, err := e.svc.PlanAddLimited("guest-2", 30, netip.Addr{}, []model.Target{tgt("192.0.2.30", "")})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summaries(p), "FORWARD") {
		t.Fatalf("no hook:\n%s", summaries(p))
	}
}

func TestPlanAdd_Validation(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	for _, name := range []string{"bob-laptop", "../x", "-x", ""} {
		if _, err := e.svc.PlanAdd(name, 30); err == nil {
			t.Errorf("PlanAdd(%q) accepted", name)
		}
	}
	for _, d := range []int{0, -1, 100000} {
		if _, err := e.svc.PlanAdd("new-one", d); err == nil {
			t.Errorf("days %d accepted", d)
		}
	}
	p, err := e.svc.PlanAdd("new-one", 1080)
	if err != nil || len(p.Changes) != 1 || strings.Join(p.Changes[0].Args, " ") != "pivpn add -n new-one nopass -d 1080" {
		t.Fatalf("%v %+v", err, p)
	}
	// bad targets / IPs
	if _, err := e.svc.PlanAddLimited("n1", 30, netip.Addr{}, []model.Target{tgt("192.0.2.30", "tcp", 0)}); err == nil {
		t.Error("port 0 accepted")
	}
	if _, err := e.svc.PlanAddLimited("n1", 30, netip.MustParseAddr("10.8.0.1"), []model.Target{tgt("192.0.2.30", "")}); err == nil {
		t.Error("server IP accepted")
	}
	if _, err := e.svc.PlanAddLimited("n1", 30, netip.MustParseAddr("10.8.0.6"), []model.Target{tgt("192.0.2.30", "")}); err == nil {
		t.Error("used IP accepted")
	}
	if _, err := e.svc.PlanAddLimited("n1", 30, netip.Addr{}, nil); err == nil {
		t.Error("no targets accepted")
	}
}

func TestPlanRevoke_RemovesRulesAndCCD(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	p, err := e.svc.PlanRevoke("guest-tablet")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"command:pivpn",
		"delete:/etc/openvpn/ccd/guest-tablet",
		"command:iptables-restore",
		"write:/var/backups/lazypivpn/rules.v4.20261230-203000",
		"command:iptables-restore",
		"write:/etc/iptables/rules.v4",
	}
	if got := kinds(p); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("order:\n%s", strings.Join(got, "\n"))
	}
	if strings.Join(p.Changes[0].Args, " ") != "pivpn revoke -n guest-tablet -y" {
		t.Errorf("argv %v", p.Changes[0].Args)
	}
	if strings.Contains(p.Changes[2].Content, "10.8.0.6") || strings.Contains(p.Changes[5].Content, "guest-tablet") {
		t.Error("rules for revoked client remain")
	}

	// alice has an .ovpn on the Pi, full access: revoke, ccd delete, ovpn delete, no firewall
	p, err = e.svc.PlanRevoke("alice-phone")
	if err != nil {
		t.Fatal(err)
	}
	// alice is connected: restart the server right after the revoke
	want = []string{"command:pivpn", "command:systemctl", "delete:/etc/openvpn/ccd/alice-phone", "delete:/home/pi/ovpns/alice-phone.ovpn"}
	if got := kinds(p); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("alice order:\n%s", strings.Join(got, "\n"))
	}
	if _, err := e.svc.PlanRevoke("bob-laptop"); err == nil {
		t.Error("revoking revoked profile accepted")
	}
	if _, err := e.svc.PlanRevoke("nobody"); err == nil {
		t.Error("revoking unknown profile accepted")
	}
}

func TestPlanRemoveOvpn(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	p, err := e.svc.PlanRemoveOvpn("alice-phone")
	if err != nil || len(p.Changes) != 1 || p.Changes[0].Kind != "delete" || p.Changes[0].Path != "/home/pi/ovpns/alice-phone.ovpn" {
		t.Fatalf("%v %+v", err, p)
	}
	if _, err := e.svc.PlanRemoveOvpn("guest-tablet"); err == nil {
		t.Error("no .ovpn but plan built")
	}
}

func TestPlanEditAccess(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	// limited -> full: ccd re-rendered without managed lines, keeps ifconfig-push; rules regenerated
	p, err := e.svc.PlanEditAccess("guest-tablet", model.Access{})
	if err != nil {
		t.Fatal(err)
	}
	ccd := p.Changes[0]
	if ccd.Path != "/etc/openvpn/ccd/guest-tablet" || ccd.Content != "ifconfig-push 10.8.0.6 255.255.255.0\n" {
		t.Fatalf("ccd %+v", ccd)
	}
	if strings.Contains(p.Changes[1].Content, "10.8.0.6") {
		t.Error("rules for client remain")
	}
	// full -> limited
	p, err = e.svc.PlanEditAccess("alice-phone", model.Access{Limited: true, Targets: []model.Target{tgt("192.0.2.30", "tcp", 80)}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Changes[0].Content, `push "route 192.0.2.30 255.255.255.255"`) || !strings.Contains(p.Changes[0].Content, "ifconfig-push 10.8.0.2") {
		t.Errorf("ccd:\n%s", p.Changes[0].Content)
	}
	if !strings.Contains(p.Changes[1].Content, "10.8.0.2/32") || !strings.Contains(p.Changes[1].Content, "10.8.0.6/32") {
		t.Errorf("live rules:\n%s", p.Changes[1].Content)
	}
	if _, err := e.svc.PlanEditAccess("alice-phone", model.Access{}); err == nil {
		t.Error("full->full accepted")
	}
	if _, err := e.svc.PlanEditAccess("bob-laptop", model.Access{}); err == nil {
		t.Error("revoked accepted")
	}
}

// TestPlanTakeover_Order pins the controller ruling: backup -> live (all
// clients' rules incl. the converted one) -> hooks -> removals -> ccd ->
// persist (from the rules.v4 with the hand-written lines removed).
func TestPlanTakeover_Order(t *testing.T) {
	e := newEnv(t, nil)
	// hand-written rules for alice-phone next to the existing block (guest-tablet)
	hand := "-A FORWARD -s 10.8.0.2/32 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n" +
		"-A FORWARD -s 10.8.0.2/32 -d 192.0.2.20/32 -j ACCEPT\n" +
		"-A FORWARD -s 10.8.0.2/32 -j DROP\n"
	rules := strings.Replace(e.read(t, "/etc/iptables/rules.v4"), "-A DOCKER-USER -j RETURN\n", "-A DOCKER-USER -j RETURN\n"+hand, 1)
	if err := e.fsys.WriteFile("/etc/iptables/rules.v4", []byte(rules), 0o640); err != nil {
		t.Fatal(err)
	}
	e.fake.Responses["iptables -w -C FORWARD -i tun0 -j LAZYPIVPN"] = absent() // a hook is missing
	s := e.snapshot(t)
	if len(s.Takeover) != 1 || s.Takeover[0].Name != "alice-phone" {
		t.Fatalf("takeover candidates %+v", s.Takeover)
	}
	p, err := e.svc.PlanTakeover(s.Takeover[0])
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(kinds(p), "\n")
	var iptDel, ccdAt, liveAt, backupAt, hookAt, persistAt = -1, -1, -1, -1, -1, -1
	for i, c := range p.Changes {
		switch {
		case c.Kind == "write" && strings.Contains(c.Path, "ccd-alice-phone"):
			backupAt = i
		case c.Kind == "command" && len(c.Args) > 0 && c.Args[0] == "iptables-restore" && c.Args[1] == "--noflush":
			liveAt = i
		case c.Kind == "command" && len(c.Args) > 3 && c.Args[2] == "-I" && hookAt < 0:
			hookAt = i
		case c.Kind == "command" && len(c.Args) > 4 && c.Args[4] == "-D" && iptDel < 0:
			iptDel = i
		case c.Kind == "write" && c.Path == "/etc/openvpn/ccd/alice-phone":
			ccdAt = i
		case c.Kind == "write" && c.Path == "/etc/iptables/rules.v4":
			persistAt = i
		}
	}
	if !(backupAt == 0 && backupAt < liveAt && liveAt < hookAt && hookAt < iptDel && iptDel < ccdAt && ccdAt < persistAt) {
		t.Fatalf("order wrong (backup %d live %d hook %d del %d ccd %d persist %d):\n%s", backupAt, liveAt, hookAt, iptDel, ccdAt, persistAt, got)
	}
	if persistAt != len(p.Changes)-1 {
		t.Error("persist must be last")
	}
	if !strings.Contains(p.Changes[liveAt].Content, "10.8.0.2/32") || !strings.Contains(p.Changes[liveAt].Content, "10.8.0.6/32") {
		t.Errorf("live restore must hold all clients' rules:\n%s", p.Changes[liveAt].Content)
	}
	final := p.Changes[persistAt].Content
	if strings.Contains(final, "-A FORWARD -s 10.8.0.2/32") || !strings.Contains(final, "# BEGIN lazypivpn") {
		t.Errorf("persisted rules.v4:\n%s", final)
	}
	if test := p.Changes[persistAt-1]; test.Content != final {
		t.Error("restore --test must validate the exact bytes that are written")
	}
}

func TestPlanRepairHooks_NothingMissing(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	if _, err := e.svc.PlanRepairHooks(); err == nil {
		t.Fatal("nothing to repair but plan built")
	}
}

func TestPlans_NeedSnapshot(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := e.svc.PlanAdd("x", 30); err == nil {
		t.Fatal("plan without snapshot")
	}
}

func TestPlanRevoke_RestartOnlyWithSession(t *testing.T) {
	e := newEnv(t, nil)
	s := e.snapshot(t)
	_ = s
	p, _ := e.svc.PlanRevoke("alice-phone")
	c := p.Changes[1]
	if strings.Join(c.Args, " ") != "systemctl restart openvpn@server" || !strings.Contains(c.Summary, "reconnect") {
		t.Fatalf("restart change %+v", c)
	}
	// guest-tablet has no session: no restart
	p, _ = e.svc.PlanRevoke("guest-tablet")
	for _, c := range p.Changes {
		if c.Args != nil && c.Args[0] == "systemctl" {
			t.Fatal("restart without a session")
		}
	}
	// the restart comes before ccd delete and firewall regeneration
	e2 := newEnv(t, nil)
	e2.snapshot(t)
	st := e2.read(t, "/var/log/openvpn-status.log")
	st = strings.ReplaceAll(st, "bob-laptop", "guest-tablet")
	e2.fsys.WriteFile("/var/log/openvpn-status.log", []byte(st), 0o644)
	e2.snapshot(t)
	p, err := e2.svc.PlanRevoke("guest-tablet")
	if err != nil {
		t.Fatal(err)
	}
	k := kinds(p)
	if k[0] != "command:pivpn" || k[1] != "command:systemctl" || k[2] != "delete:/etc/openvpn/ccd/guest-tablet" || k[3] != "command:iptables-restore" {
		t.Fatalf("order: %v", k)
	}
}

func TestPlans_RefuseWhenBlockUnreadable(t *testing.T) {
	e := newEnv(t, nil)
	rules := strings.Replace(e.read(t, "/etc/iptables/rules.v4"), "-j DROP\n-A LAZYPIVPN-IN", "-j DROP\n-A LAZYPIVPN-IN", 1)
	// corrupt one block line (unterminated quote)
	rules = strings.Replace(rules, `--comment "lazypivpn:guest-tablet:nas"`, `--comment "lazypivpn:guest-tablet:nas`, 1)
	e.fsys.WriteFile("/etc/iptables/rules.v4", []byte(rules), 0o640)
	s := e.snapshot(t)
	if len(s.Warnings) == 0 {
		t.Fatal("no warning")
	}
	if _, err := e.svc.PlanAddLimited("g2", 30, netip.Addr{}, []model.Target{tgt("192.0.2.30", "")}); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Errorf("AddLimited: %v", err)
	}
	if _, err := e.svc.PlanEditAccess("alice-phone", model.Access{Limited: true, Targets: []model.Target{tgt("192.0.2.30", "")}}); err == nil {
		t.Error("EditAccess accepted")
	}
	if _, err := e.svc.PlanRepairHooks(); err == nil {
		t.Error("RepairHooks accepted")
	}
	// a plan that never touches the firewall still works
	if _, err := e.svc.PlanAdd("plain", 30); err != nil {
		t.Error(err)
	}
}

func TestPlans_RefuseWhenHookStateUnknown(t *testing.T) {
	e := newEnv(t, func(_ string, r map[string]sys.FakeResp) {
		r["iptables -w -S LAZYPIVPN"] = sys.FakeResp{Err: &sys.ExitError{Code: 4}}
	})
	e.snapshot(t)
	if _, err := e.svc.PlanAddLimited("g2", 30, netip.Addr{}, []model.Target{tgt("192.0.2.30", "")}); err == nil {
		t.Error("accepted with unknown hook state")
	}
}

func TestPlans_CarryGuards(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	p, err := e.svc.PlanAddLimited("guest-2", 30, netip.Addr{}, []model.Target{tgt("192.0.2.30", "")})
	if err != nil {
		t.Fatal(err)
	}
	var rules, ccd bool
	for _, g := range p.Guards {
		rules = rules || (g.Path == "/etc/iptables/rules.v4" && !g.Absent && g.SHA256 != "")
		ccd = ccd || (g.Path == "/etc/openvpn/ccd/guest-2" && g.Absent)
	}
	if !rules || !ccd {
		t.Fatalf("guards %+v", p.Guards)
	}
	// rules.v4 changed between snapshot and plan: refuse
	e.fsys.WriteFile("/etc/iptables/rules.v4", []byte(e.read(t, "/etc/iptables/rules.v4")+"# x\n"), 0o640)
	if _, err := e.svc.PlanAddLimited("guest-3", 30, netip.Addr{}, []model.Target{tgt("192.0.2.30", "")}); err == nil {
		t.Error("plan built from stale snapshot")
	}
}
