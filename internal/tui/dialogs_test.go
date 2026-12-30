package tui

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"lazypivpn/internal/access"
	"lazypivpn/internal/model"
	"lazypivpn/internal/sys"
)

// flat removes the box drawing and collapses whitespace, so text that the
// dialog wrapped can be matched whole.
func flat(v string) string {
	v = strings.NewReplacer("│", " ", "╭", " ", "╰", " ", "╮", " ", "╯", " ", "─", " ").Replace(v)
	return strings.Join(strings.Fields(v), " ")
}

func openPreviewFor(f *fakePlanner) *app {
	a := fakeApp(f)
	a = send(a, "a")
	a = typeText(a, "carol-pad")
	return send(a, "enter")
}

func TestPreview_ShowsEveryChangeAndArgv(t *testing.T) {
	a := openPreviewFor(&fakePlanner{plan: samplePlan()})
	mustContain(t, a.View(), "Add profile carol-pad",
		"1. Create profile carol-pad with pivpn", "$ pivpn add -n carol-pad nopass -d 1080",
		"2. Write the ccd file", "write /etc/openvpn/ccd/carol-pad", "+ ifconfig-push 10.8.0.9 255.255.255.0",
		"3. Delete /tmp/x.ovpn", "delete /tmp/x.ovpn", "enter apply", "esc cancel")
}

func TestPreview_ApplyOnEnterOnly(t *testing.T) {
	f := &fakePlanner{plan: samplePlan(), applyDone: 3}
	a := openPreviewFor(f)
	a = send(a, "esc")
	if f.applies != 0 || a.dlg != nil {
		t.Fatalf("esc: applies=%d dlg=%v", f.applies, a.dlg)
	}
	// other keys do not apply either
	a = openPreviewFor(f)
	a = send(a, "y", "a", "x", "space")
	if f.applies != 0 || a.dlg == nil {
		t.Fatalf("stray keys applied: %d", f.applies)
	}
	cmd := sendCmd(a, "enter")
	drain(a, cmd)
	if f.applies != 1 {
		t.Errorf("enter: applies = %d", f.applies)
	}
	if f.snapForces != 1 {
		t.Errorf("SnapshotForce after apply: %d", f.snapForces)
	}
	mustContain(t, a.View(), "✓", "applied 3 change(s)")
}

func TestApply_NoDoubleApplyAndKeysIgnored(t *testing.T) {
	f := &fakePlanner{plan: samplePlan(), applyDone: 3}
	a := openPreviewFor(f)
	cmd := sendCmd(a, "enter")
	if !a.applying {
		t.Fatal("not applying")
	}
	mustContain(t, a.View(), "Applying Add profile carol-pad")
	if c := sendCmd(a, "enter"); c != nil {
		t.Error("second enter started something")
	}
	a = send(a, "a", "d", "T", "esc")
	if a.form != nil || a.dlg != nil {
		t.Error("keys acted while applying")
	}
	drain(a, cmd)
	if f.applies != 1 || a.applying {
		t.Errorf("applies=%d applying=%v", f.applies, a.applying)
	}
}

func TestRevoke_ConfirmText(t *testing.T) {
	f := &fakePlanner{plan: model.Plan{Title: "Revoke profile alice-phone", Changes: []model.Change{
		{Kind: "command", Args: []string{"pivpn", "revoke", "-n", "alice-phone", "-y"}, Summary: "Revoke profile alice-phone with pivpn"}}}}
	a := send(fakeApp(f), "2", "d")
	mustContain(t, a.View(),
		"Revoke alice-phone? This cannot be undone: the certificate is revoked and the device can no longer connect.")
	if strings.Contains(a.View(), "reconnect briefly") {
		t.Error("restart warning without a restart in the plan")
	}
	// anything but y cancels, nothing applied
	b := send(send(fakeApp(f), "2", "d"), "x")
	if b.dlg != nil || f.applies != 0 {
		t.Error("non-y did not cancel")
	}
	a = send(a, "y")
	mustContain(t, a.View(), "Revoke profile alice-phone with pivpn", "enter apply")
}

func TestRevoke_WithRestartText(t *testing.T) {
	e := newSvcEnv(t, func(fsys sys.FS, resp map[string]sys.FakeResp) {
		status, _ := fsys.ReadFile("/var/log/openvpn-status.log")
		_ = status
	})
	// alice-phone has a live session in the fixture status log
	if p := e.app.snap.Profiles; len(connected(p)) == 0 {
		t.Skip("fixture has no connected client")
	}
	e.selectProfile("alice-phone")
	a := send(e.app, "d")
	mustContain(t, a.View(), "All connected clients will reconnect briefly (OpenVPN restart) so the revoked session ends immediately.")
	a = send(a, "y")
	mustContain(t, a.View(), "systemctl restart openvpn@server")
}

func TestApplyFailure_Message(t *testing.T) {
	f := &fakePlanner{plan: samplePlan(), applyDone: 2, applyErr: errors.New("iptables exploded")}
	a := openPreviewFor(f)
	drain(a, sendCmd(a, "enter"))
	v := a.View()
	mustContain(t, v, "Failed at step 3 of 3", "Delete /tmp/x.ovpn", "iptables exploded",
		"Steps 1..2 were applied and logged.")
	if f.snapForces != 1 {
		t.Errorf("no refresh after failed apply")
	}
	a = send(a, "x")
	if a.dlg != nil {
		t.Error("result not dismissed")
	}
}

func TestApplyFailure_FirstStepNothingApplied(t *testing.T) {
	f := &fakePlanner{plan: samplePlan(), applyErr: errBoom}
	a := openPreviewFor(f)
	drain(a, sendCmd(a, "enter"))
	mustContain(t, a.View(), "Failed at step 1 of 3", "No earlier step was applied.")
}

func TestApply_LogFailureAfterAllApplied(t *testing.T) {
	f := &fakePlanner{plan: samplePlan(), applyDone: 3, applyErr: errors.New("change log: disk full")}
	a := openPreviewFor(f)
	drain(a, sendCmd(a, "enter"))
	mustContain(t, a.View(), "All 3 change(s) were applied", "disk full")
}

func TestStalePlan_RefreshesAndReopensPreview(t *testing.T) {
	stale := fmt.Errorf("guard: /etc/iptables/rules.v4 changed since the plan was made")
	f := &fakePlanner{plan: samplePlan(), applyErrs: []error{stale}}
	a := openPreviewFor(f)
	drain(a, sendCmd(a, "enter"))
	if f.snapForces != 1 {
		t.Errorf("SnapshotForce = %d", f.snapForces)
	}
	if len(f.plans) != 2 {
		t.Errorf("plan was not rebuilt: %v", f.plans)
	}
	if a.dlg == nil || a.dlg.kind != dlgPreview {
		t.Fatal("preview not re-opened")
	}
	mustContain(t, a.View(), "Something changed on the server — refreshed, please review again", "Create profile carol-pad")
	// second Enter applies the fresh plan
	f.applyDone = 3
	drain(a, sendCmd(a, "enter"))
	if f.applies != 2 {
		t.Errorf("applies = %d", f.applies)
	}
}

func TestStalePlan_RebuildFailsShowsMessage(t *testing.T) {
	stale := fmt.Errorf("x changed since the plan was made")
	f := &fakePlanner{plan: samplePlan(), applyErrs: []error{stale}}
	a := openPreviewFor(f)
	f.planErr = errBoom
	drain(a, sendCmd(a, "enter"))
	mustContain(t, a.View(), "Something changed on the server", "boom")
}

func TestStaleText_OnlyWhenNothingDone(t *testing.T) {
	// "changed since the plan was made" with done > 0 is a normal failure
	f := &fakePlanner{plan: samplePlan(), applyDone: 1, applyErr: errors.New("changed since the plan was made")}
	a := openPreviewFor(f)
	drain(a, sendCmd(a, "enter"))
	mustContain(t, a.View(), "Failed at step 2 of 3")
}

func TestPlanRefusal_ShownNotCrash(t *testing.T) {
	f := &fakePlanner{planErr: errors.New("firewall block unreadable (x): fix it first")}
	a := send(fakeApp(f), "2", "d")
	mustContain(t, a.View(), "Cannot revoke alice-phone", "firewall block unreadable")
	a = send(a, "x")
	if a.dlg != nil {
		t.Error("dialog stuck")
	}
}

func TestRemoveOvpn_Preview(t *testing.T) {
	f := &fakePlanner{plan: model.Plan{Title: "Remove .ovpn of alice-phone", Changes: []model.Change{
		{Kind: "delete", Path: "/home/pi/ovpns/alice-phone.ovpn", Summary: "Delete /home/pi/ovpns/alice-phone.ovpn"}}}}
	a := send(fakeApp(f), "2", "x")
	mustContain(t, a.View(), "Delete /home/pi/ovpns/alice-phone.ovpn", "enter apply")
}

// ---- takeover ----

func candidate(name, ip string, lines, unconv []access.RuleLine) access.Candidate {
	c := access.Candidate{Name: name, VPNIP: netip.MustParseAddr(ip), Lines: lines, Unconvertible: unconv}
	if len(unconv) == 0 {
		c.Access = model.Access{Limited: true, Targets: []model.Target{{IP: netip.MustParseAddr("192.0.2.20"), Proto: "tcp", Ports: []uint16{80, 443}, Label: "nas"}}}
	}
	return c
}

func takeoverApp(f *fakePlanner, cands ...access.Candidate) *app {
	a := fakeApp(f)
	s := fixtureSnap()
	s.Takeover = cands
	_, _ = a.Update(snapshotMsg{Snapshot: s})
	return a
}

func TestTakeover_DialogShowsLinesTargetsAndNote(t *testing.T) {
	f := &fakePlanner{plan: model.Plan{Title: "Take over alice-phone", Changes: []model.Change{
		{Kind: "command", Args: []string{"iptables", "-D", "FORWARD"}, Summary: "Remove old rule"}}}}
	good := candidate("alice-phone", "10.8.0.2",
		[]access.RuleLine{{Table: "filter", Line: "-A FORWARD -s 10.8.0.2/32 -d 192.0.2.20/32 -j ACCEPT"},
			{Table: "mangle", Line: "-A PREROUTING -s 10.8.0.2/32 -j DROP"}}, nil)
	bad := candidate("bob-laptop", "10.8.0.5", nil,
		[]access.RuleLine{{Table: "filter", Line: "-A FORWARD -s 10.8.0.5/32 -p icmp -j ACCEPT"}})
	a := takeoverApp(f, good, bad)
	a = send(a, "T")
	v := a.View()
	mustContain(t, flat(v),
		"alice-phone", "[filter] -A FORWARD -s 10.8.0.2/32 -d 192.0.2.20/32 -j ACCEPT",
		"[mangle] -A PREROUTING -s 10.8.0.2/32 -j DROP", "192.0.2.20 tcp 80,443",
		"lazypivpn's rules sit at the top of FORWARD/DOCKER-USER;",
		"other hand-written restrictions placed before these lines will no longer apply to this client.",
		"bob-laptop", "can't convert", "left untouched", "-A FORWARD -s 10.8.0.5/32 -p icmp -j ACCEPT")
	// the unconvertible client is not selectable
	a = send(a, "j", "enter")
	if len(f.plans) != 0 || a.dlg == nil || a.dlg.kind != dlgTakeover {
		t.Fatalf("unconvertible client was selectable: plans=%v", f.plans)
	}
	a = send(a, "k", "enter")
	if len(f.plans) != 1 || f.plans[0] != "takeover" || f.lastArgs != nil && len(f.lastArgs) > 0 && f.lastArgs[0] != "alice-phone" {
		t.Errorf("plans %v %v", f.plans, f.lastArgs)
	}
	mustContain(t, flat(a.View()), "Remove old rule", "lazypivpn's rules sit at the top")
	// nothing applied until Enter
	if f.applies != 0 {
		t.Error("applied early")
	}
}

func TestTakeover_AllUnconvertibleNothingToPlan(t *testing.T) {
	f := &fakePlanner{}
	bad := candidate("bob-laptop", "10.8.0.5", nil, []access.RuleLine{{Table: "filter", Line: "-A FORWARD -s 10.8.0.5/32 -j ACCEPT"}})
	a := send(takeoverApp(f, bad), "T", "enter")
	if len(f.plans) != 0 {
		t.Error("planned an unconvertible client")
	}
	a = send(a, "esc")
	if a.dlg != nil {
		t.Error("esc did not close")
	}
}

func TestTakeover_RealService(t *testing.T) {
	e := newSvcEnv(t, func(fsys sys.FS, resp map[string]sys.FakeResp) {
		b, _ := fsys.ReadFile("/etc/iptables/rules.v4")
		hand := "-A FORWARD -s 10.8.0.2/32 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n" +
			"-A FORWARD -s 10.8.0.2/32 -d 192.0.2.20/32 -j ACCEPT\n" +
			"-A FORWARD -s 10.8.0.2/32 -j DROP\n"
		out := strings.Replace(string(b), "-A DOCKER-USER -j RETURN\n", "-A DOCKER-USER -j RETURN\n"+hand, 1)
		if err := fsys.WriteFile("/etc/iptables/rules.v4", []byte(out), 0o640); err != nil {
			t.Fatal(err)
		}
	})
	mustContain(t, strings.Join(e.app.banner(), "\n"), "hand-written rules can be taken over")
	a := send(e.app, "T")
	mustContain(t, a.View(), "alice-phone", "[filter] -A FORWARD -s 10.8.0.2/32 -d 192.0.2.20/32 -j ACCEPT", "192.0.2.20")
	a = send(a, "enter")
	if a.dlg == nil || a.dlg.kind != dlgPreview {
		t.Fatalf("no preview: %v", a.View())
	}
	mustContain(t, flat(a.View()), "lazypivpn's rules sit at the top", "$ iptables")
	// every command in the preview would run; allow them and apply
	e.allowCommands(a.dlg.plan)
	drain(a, sendCmd(a, "enter"))
	mustContain(t, a.View(), "✓")
	if n := a.takeoverCount(); n != 0 {
		t.Errorf("takeover candidates remain after apply: %d", n)
	}
}

// ---- repair ----

func TestRepairHooks_PreviewAndApply(t *testing.T) {
	e := newSvcEnv(t, func(fsys sys.FS, resp map[string]sys.FakeResp) {
		resp["iptables -w -C FORWARD -i tun0 -j LAZYPIVPN"] = absent()
	})
	if !e.app.hooksMissing() {
		t.Skip("fixture has no limited profile / hook state")
	}
	a := send(e.app, "F")
	if a.dlg == nil || a.dlg.kind != dlgPreview {
		t.Fatalf("no repair preview\n%s", a.View())
	}
	mustContain(t, a.View(), "Re-apply firewall", "$ iptables", "enter apply")
	a = send(a, "esc")
	if a.dlg != nil {
		t.Error("esc")
	}
}
