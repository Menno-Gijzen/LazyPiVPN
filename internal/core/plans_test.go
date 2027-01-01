package core

import (
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
	"net/netip"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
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
	p, err := e.svc.PlanAddLimited("guest-2", 1080, "", netip.Addr{}, []model.Target{
		tgt("192.0.2.30", "tcp", 80), tgt("192.0.2.30", "tcp", 443), tgt("192.0.2.31", ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	c := p.Changes
	// ruled order (I1): backup, --test, live, hooks, then pivpn/ccd, then the write
	want := []string{
		"write:/var/backups/lazypivpn/rules.v4.20261230-203000",
		"command:iptables-restore", // --test
		"command:iptables-restore", // live
		// hooks: all present in the fixture, so none
		"command:pivpn",
		"write:/etc/openvpn/ccd/guest-2",
		"write:/etc/iptables/rules.v4",
	}
	if got := kinds(p); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("order:\n%s", strings.Join(got, "\n"))
	}
	if got := strings.Join(c[1].Args, " "); got != "iptables-restore --test" || c[1].Content != c[5].Content {
		t.Fatalf("second change must --test the exact bytes written: %q", got)
	}
	if got := strings.Join(c[2].Args, " "); got != "iptables-restore --noflush" {
		t.Fatalf("third change %q", got)
	}
	if got := strings.Join(c[3].Args, " "); got != "pivpn add -n guest-2 nopass -d 1080" {
		t.Fatalf("pivpn change %q", got)
	}
	ccd := c[4].Content
	// .2 and .6 have ccd IPs, .3 is held by a live session (revoked bob-laptop)
	if !strings.Contains(ccd, "ifconfig-push 10.8.0.4 255.255.255.0\n") || !strings.Contains(ccd, "push-remove redirect-gateway") {
		t.Errorf("ccd:\n%s", ccd)
	}
	if n := strings.Count(ccd, `push "route 192.0.2.30 255.255.255.255"`); n != 1 {
		t.Errorf("route .30 emitted %d times:\n%s", n, ccd)
	}
	live := c[2].Content
	if !strings.Contains(live, "10.8.0.4/32") || !strings.Contains(live, "10.8.0.6/32") {
		t.Errorf("live restore must hold ALL clients' rules:\n%s", live)
	}
	if !strings.Contains(c[5].Content, "# BEGIN lazypivpn") || !strings.Contains(c[5].Content, "10.8.0.4/32") {
		t.Error("persisted block missing new client")
	}
}

func TestPlanAddLimited_IncludesMissingHooks(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	e.svc.last.hooks.Forward = false
	p, err := e.svc.PlanAddLimited("guest-2", 30, "", netip.Addr{}, []model.Target{tgt("192.0.2.30", "")})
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
		if _, err := e.svc.PlanAdd(name, 30, ""); err == nil {
			t.Errorf("PlanAdd(%q) accepted", name)
		}
	}
	for _, d := range []int{0, -1, 100000} {
		if _, err := e.svc.PlanAdd("new-one", d, ""); err == nil {
			t.Errorf("days %d accepted", d)
		}
	}
	p, err := e.svc.PlanAdd("new-one", 1080, "")
	if err != nil || len(p.Changes) != 1 || strings.Join(p.Changes[0].Args, " ") != "pivpn add -n new-one nopass -d 1080" {
		t.Fatalf("%v %+v", err, p)
	}
	// bad targets / IPs
	if _, err := e.svc.PlanAddLimited("n1", 30, "", netip.Addr{}, []model.Target{tgt("192.0.2.30", "tcp", 0)}); err == nil {
		t.Error("port 0 accepted")
	}
	if _, err := e.svc.PlanAddLimited("n1", 30, "", netip.MustParseAddr("10.8.0.1"), []model.Target{tgt("192.0.2.30", "")}); err == nil {
		t.Error("server IP accepted")
	}
	if _, err := e.svc.PlanAddLimited("n1", 30, "", netip.MustParseAddr("10.8.0.6"), []model.Target{tgt("192.0.2.30", "")}); err == nil {
		t.Error("used IP accepted")
	}
	if _, err := e.svc.PlanAddLimited("n1", 30, "", netip.Addr{}, nil); err == nil {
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
	// ruled exception (I1/I5): revoke, verify, restart (limited: always), ccd delete,
	// then backup, --test, live, write: limits go only after the session is gone
	want := []string{
		"command:pivpn",
		"write:/etc/openvpn/ccd/guest-tablet", // pivpn deletes it: put back until verified
		"verify:",
		"command:systemctl",
		"delete:/etc/openvpn/ccd/guest-tablet",
		"write:/var/backups/lazypivpn/rules.v4.20261230-203000",
		"command:iptables-restore",
		"command:iptables-restore",
		"write:/etc/iptables/rules.v4",
	}
	if got := kinds(p); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("order:\n%s", strings.Join(got, "\n"))
	}
	if strings.Join(p.Changes[0].Args, " ") != "pivpn revoke -y guest-tablet" {
		t.Errorf("argv %v", p.Changes[0].Args)
	}
	if strings.Join(p.Changes[6].Args, " ") != "iptables-restore --test" || strings.Join(p.Changes[7].Args, " ") != "iptables-restore --noflush" {
		t.Errorf("--test must come before the live load: %v %v", p.Changes[6].Args, p.Changes[7].Args)
	}
	if strings.Contains(p.Changes[7].Content, "10.8.0.6") || strings.Contains(p.Changes[8].Content, "guest-tablet") {
		t.Error("rules for revoked client remain")
	}

	// alice has an .ovpn on the Pi, full access: revoke, ccd delete, ovpn delete, no firewall
	p, err = e.svc.PlanRevoke("alice-phone")
	if err != nil {
		t.Fatal(err)
	}
	// alice is connected: restart the server right after the revoke
	want = []string{"command:pivpn", "verify:", "command:systemctl", "delete:/etc/openvpn/ccd/alice-phone", "delete:/home/pi/ovpns/alice-phone.ovpn"}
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
	want := []string{
		"write:/var/backups/lazypivpn/rules.v4.20261230-203000",
		"command:iptables-restore", // --test
		"command:iptables-restore", // live
		"write:/etc/openvpn/ccd/guest-tablet",
		"write:/etc/iptables/rules.v4",
	}
	if got := kinds(p); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("order:\n%s", strings.Join(got, "\n"))
	}
	ccd := p.Changes[3]
	if ccd.Content != "ifconfig-push 10.8.0.6 255.255.255.0\n" {
		t.Fatalf("ccd %+v", ccd)
	}
	if strings.Contains(p.Changes[2].Content, "10.8.0.6") {
		t.Error("rules for client remain")
	}
	// full -> limited
	p, err = e.svc.PlanEditAccess("alice-phone", model.Access{Limited: true, Targets: []model.Target{tgt("192.0.2.30", "tcp", 80)}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Changes[3].Content, `push "route 192.0.2.30 255.255.255.255"`) || !strings.Contains(p.Changes[3].Content, "ifconfig-push 10.8.0.2") {
		t.Errorf("ccd:\n%s", p.Changes[3].Content)
	}
	if !strings.Contains(p.Changes[2].Content, "10.8.0.2/32") || !strings.Contains(p.Changes[2].Content, "10.8.0.6/32") {
		t.Errorf("live rules:\n%s", p.Changes[2].Content)
	}
	// alice is connected on her ccd IP: no restart needed
	if hasCmd(p, "systemctl") {
		t.Error("restart although the session IP does not change")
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
	var iptDel, ccdAt, liveAt, backupAt, rulesBackupAt, testAt, hookAt, persistAt = -1, -1, -1, -1, -1, -1, -1, -1
	for i, c := range p.Changes {
		switch {
		case c.Kind == "write" && strings.Contains(c.Path, "ccd-alice-phone"):
			backupAt = i
		case c.Kind == "write" && strings.Contains(c.Path, "/var/backups/lazypivpn/rules.v4."):
			rulesBackupAt = i
		case c.Kind == "command" && strings.Join(c.Args, " ") == "iptables-restore --test":
			testAt = i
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
	if !(backupAt == 0 && rulesBackupAt == 1 && testAt == 2 && liveAt == 3 && liveAt < hookAt && hookAt < iptDel && iptDel < ccdAt && ccdAt < persistAt) {
		t.Fatalf("order wrong (backup %d rules backup %d test %d live %d hook %d del %d ccd %d persist %d):\n%s",
			backupAt, rulesBackupAt, testAt, liveAt, hookAt, iptDel, ccdAt, persistAt, got)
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
	if test := p.Changes[testAt]; test.Content != final {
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
	if _, err := e.svc.PlanAdd("x", 30, ""); err == nil {
		t.Fatal("plan without snapshot")
	}
}

func hasCmd(p model.Plan, name string) bool {
	for _, c := range p.Changes {
		if c.Kind == "command" && len(c.Args) > 0 && c.Args[0] == name {
			return true
		}
	}
	return false
}

// TestPlanRevoke_Restart pins ruling I5: a full profile restarts only with a
// session; a limited profile always restarts (it may have connected after
// the refresh, and its limits are removed).
func TestPlanRevoke_Restart(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	p, _ := e.svc.PlanRevoke("alice-phone") // full, connected
	c := p.Changes[2]
	if strings.Join(c.Args, " ") != "systemctl restart openvpn@server" || !strings.Contains(c.Summary, "reconnect") {
		t.Fatalf("restart change %+v", c)
	}
	// guest-tablet is limited and has no session: restart anyway
	p, _ = e.svc.PlanRevoke("guest-tablet")
	if !hasCmd(p, "systemctl") {
		t.Fatal("limited revoke without restart")
	}
	// a full profile without a session: no restart
	e3 := newEnv(t, nil)
	if err := e3.fsys.WriteFile("/etc/openvpn/easy-rsa/pki/index.txt",
		[]byte(e3.read(t, "/etc/openvpn/easy-rsa/pki/index.txt")+"V\t290301120000Z\t\t0A1B30\tunknown\t/CN=carol-pad\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e3.snapshot(t)
	p, err := e3.svc.PlanRevoke("carol-pad")
	if err != nil {
		t.Fatal(err)
	}
	if hasCmd(p, "systemctl") {
		t.Fatal("restart for a full profile without a session")
	}
	// the restart comes before ccd delete and firewall regeneration
	e2 := newEnv(t, nil)
	e2.snapshot(t)
	st := e2.read(t, "/var/log/openvpn-status.log")
	st = strings.ReplaceAll(st, "bob-laptop", "guest-tablet")
	e2.fsys.WriteFile("/var/log/openvpn-status.log", []byte(st), 0o644)
	e2.snapshot(t)
	p, err = e2.svc.PlanRevoke("guest-tablet")
	if err != nil {
		t.Fatal(err)
	}
	k := kinds(p)
	if k[0] != "command:pivpn" || k[1] != "write:/etc/openvpn/ccd/guest-tablet" || k[2] != "verify:" ||
		k[3] != "command:systemctl" || k[4] != "delete:/etc/openvpn/ccd/guest-tablet" || !strings.HasPrefix(k[5], "write:/var/backups/") {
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
	if _, err := e.svc.PlanAddLimited("g2", 30, "", netip.Addr{}, []model.Target{tgt("192.0.2.30", "")}); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Errorf("AddLimited: %v", err)
	}
	if _, err := e.svc.PlanEditAccess("alice-phone", model.Access{Limited: true, Targets: []model.Target{tgt("192.0.2.30", "")}}); err == nil {
		t.Error("EditAccess accepted")
	}
	if _, err := e.svc.PlanRepairHooks(); err == nil {
		t.Error("RepairHooks accepted")
	}
	// a plan that never touches the firewall still works
	if _, err := e.svc.PlanAdd("plain", 30, ""); err != nil {
		t.Error(err)
	}
}

func TestPlans_RefuseWhenHookStateUnknown(t *testing.T) {
	e := newEnv(t, func(_ string, r map[string]sys.FakeResp) {
		r["iptables -w -S LAZYPIVPN"] = sys.FakeResp{Err: &sys.ExitError{Code: 4}}
	})
	e.snapshot(t)
	if _, err := e.svc.PlanAddLimited("g2", 30, "", netip.Addr{}, []model.Target{tgt("192.0.2.30", "")}); err == nil {
		t.Error("accepted with unknown hook state")
	}
}

func TestPlans_CarryGuards(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	p, err := e.svc.PlanAddLimited("guest-2", 30, "", netip.Addr{}, []model.Target{tgt("192.0.2.30", "")})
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
	if _, err := e.svc.PlanAddLimited("guest-3", 30, "", netip.Addr{}, []model.Target{tgt("192.0.2.30", "")}); err == nil {
		t.Error("plan built from stale snapshot")
	}
}

// TestPlans_RefuseWhenOwnRulesOutsideBlock pins ruling I2: after a
// "netfilter-persistent save" the chains sit in rules.v4 as plain lines, so
// the block alone no longer tells which clients are limited.
func TestPlans_RefuseWhenOwnRulesOutsideBlock(t *testing.T) {
	e := newEnv(t, nil)
	saved := "-A FORWARD -i tun0 -j LAZYPIVPN\n" +
		"-A LAZYPIVPN -s 10.8.0.6/32 -m comment --comment lazypivpn:guest-tablet -j DROP\n"
	rules := strings.Replace(e.read(t, "/etc/iptables/rules.v4"), "-A DOCKER-USER -j RETURN\n", "-A DOCKER-USER -j RETURN\n"+saved, 1)
	e.fsys.WriteFile("/etc/iptables/rules.v4", []byte(rules), 0o640)
	s := e.snapshot(t)
	if !strings.Contains(strings.Join(s.Warnings, "\n"), "outside its block") {
		t.Fatalf("no warning: %v", s.Warnings)
	}
	const want = "rules.v4 contains lazypivpn rules outside its block (netfilter-persistent save?) — fix by hand"
	check := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	_, err := e.svc.PlanAddLimited("g2", 30, "", netip.Addr{}, []model.Target{tgt("192.0.2.30", "")})
	check("AddLimited", err)
	_, err = e.svc.PlanEditAccess("guest-tablet", model.Access{})
	check("EditAccess", err)
	_, err = e.svc.PlanRevoke("guest-tablet")
	check("Revoke limited", err)
	e.svc.last.hooks.Forward = false
	_, err = e.svc.PlanRepairHooks()
	check("RepairHooks", err)
	// plans that never touch the firewall still work
	if _, err := e.svc.PlanAdd("plain", 30, ""); err != nil {
		t.Error(err)
	}
}

// TestPlanEditAccess_RestartWhenSessionIPChanges pins ruling I4: a connected
// profile whose VPN IP changes is reconnected (OpenVPN restart, last).
func TestPlanEditAccess_RestartWhenSessionIPChanges(t *testing.T) {
	lim := model.Access{Limited: true, Targets: []model.Target{tgt("192.0.2.30", "tcp", 80)}}
	for _, tc := range []struct {
		name, ccd, wantIP string
	}{
		{"no ccd file", "", "10.8.0.4"}, // .2 (session) .3 (session) .6 (ccd) are taken
		{"ccd with another IP", "ifconfig-push 10.8.0.9 255.255.255.0\n", "10.8.0.9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil)
			if tc.ccd == "" {
				if err := e.fsys.Remove("/etc/openvpn/ccd/alice-phone"); err != nil {
					t.Fatal(err)
				}
			} else {
				e.fsys.WriteFile("/etc/openvpn/ccd/alice-phone", []byte(tc.ccd), 0o644)
			}
			e.snapshot(t) // alice is connected on 10.8.0.2 (status file)
			p, err := e.svc.PlanEditAccess("alice-phone", lim)
			if err != nil {
				t.Fatal(err)
			}
			k := kinds(p)
			want := []string{
				"write:/var/backups/lazypivpn/rules.v4.20261230-203000",
				"command:iptables-restore", "command:iptables-restore",
				"write:/etc/openvpn/ccd/alice-phone",
				"write:/etc/iptables/rules.v4",
				"command:systemctl",
			}
			if strings.Join(k, "|") != strings.Join(want, "|") {
				t.Fatalf("order:\n%s", strings.Join(k, "\n"))
			}
			if !strings.Contains(p.Changes[3].Content, "ifconfig-push "+tc.wantIP+" ") {
				t.Errorf("ccd:\n%s", p.Changes[3].Content)
			}
			last := p.Changes[len(p.Changes)-1]
			if strings.Join(last.Args, " ") != "systemctl restart openvpn@server" || !strings.Contains(last.Summary, "all clients reconnect briefly") {
				t.Errorf("restart %+v", last)
			}
		})
	}
}

func TestUsedIPs_IncludeSessionsAndServer(t *testing.T) {
	e := newEnv(t, nil)
	s := e.snapshot(t)
	got := map[string]bool{}
	for _, a := range s.UsedIPs {
		got[a.String()] = true
	}
	// .1 server, .2 alice (ccd + session), .3 revoked bob's live session, .6 guest (ccd)
	for _, w := range []string{"10.8.0.1", "10.8.0.2", "10.8.0.3", "10.8.0.6"} {
		if !got[w] {
			t.Errorf("%s missing from %v", w, s.UsedIPs)
		}
	}
	if _, err := e.svc.PlanAddLimited("n1", 30, "", netip.MustParseAddr("10.8.0.3"), []model.Target{tgt("192.0.2.30", "")}); err == nil {
		t.Error("IP of a live session accepted")
	}
}
