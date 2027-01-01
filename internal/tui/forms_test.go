package tui

import (
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

func typeText(a *app, s string) *app {
	for _, r := range s {
		if r == ' ' {
			a = send(a, "space")
		} else {
			a = send(a, string(r))
		}
	}
	return a
}

// fillLimited fills the add-limited form: name, then the first target row.
func fillLimited(a *app, name, ip, proto, ports, label string) *app {
	a = typeText(a, name)
	a = send(a, "tab", "tab", "tab", "tab", "tab") // days, vpn ip, password, repeat, first target ip
	a = typeText(a, ip)
	a = send(a, "tab")
	a = typeText(a, proto)
	a = send(a, "tab")
	a = typeText(a, ports)
	a = send(a, "tab")
	return typeText(a, label)
}

func TestLimitedForm_InvalidTargetBlocksSubmit(t *testing.T) {
	f := &fakePlanner{plan: samplePlan()}
	a := send(fakeApp(f), "l")
	a = fillLimited(a, "carol-pad", "192.0.2.50", "icmp", "443", "nas")
	a = send(a, "enter")
	if a.form == nil || a.dlg != nil {
		t.Fatal("invalid target must keep the form open")
	}
	mustContain(t, a.View(), "protocol must be tcp or udp when ports are set")
	if len(f.plans) != 0 {
		t.Errorf("plan was built despite errors: %v", f.plans)
	}
}

func TestForm_NoPlanWhileErrors_Various(t *testing.T) {
	for name, tc := range map[string]struct{ name, ip, proto, ports, want string }{
		"bad ip":         {"carol-pad", "999.1.1.1", "", "", "not an IPv4 address"},
		"bad port":       {"carol-pad", "192.0.2.50", "tcp", "70000", "is not a port"},
		"duplicate":      {"alice-phone", "192.0.2.50", "", "", "already exists"},
		"bad name":       {"-nope", "192.0.2.50", "", "", "name must be"},
		"ports bad prot": {"carol-pad", "192.0.2.50", "icmp", "80", "protocol must be"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakePlanner{plan: samplePlan()}
			a := fillLimited(send(fakeApp(f), "l"), tc.name, tc.ip, tc.proto, tc.ports, "")
			a = send(a, "enter")
			mustContain(t, a.View(), tc.want)
			if len(f.plans) != 0 || a.dlg != nil {
				t.Errorf("plan built: %v", f.plans)
			}
		})
	}
}

func TestLimitedForm_ValidSubmitPlansAndPreviews(t *testing.T) {
	f := &fakePlanner{plan: samplePlan()}
	a := send(fakeApp(f), "l")
	a = fillLimited(a, "carol-pad", "192.0.2.50", "tcp", "80, 443", "nas")
	a = send(a, "enter")
	if len(f.plans) != 1 || f.plans[0] != "addLimited" {
		t.Fatalf("plans = %v", f.plans)
	}
	if f.lastArgs[0] != "carol-pad" || f.lastArgs[1] != 1080 || f.lastArgs[2].(interface{ String() string }).String() != "10.8.0.3" {
		t.Errorf("args %v", f.lastArgs)
	}
	ts := f.lastArgs[3].([]model.Target)
	if len(ts) != 1 || ts[0].Proto != "tcp" || len(ts[0].Ports) != 2 || ts[0].Label != "nas" {
		t.Errorf("targets %+v", ts)
	}
	if a.form != nil || a.dlg == nil || a.dlg.kind != dlgPreview {
		t.Error("expected the preview")
	}
}

func TestLimitedForm_PrefillsIPAndShowsBlockedNote(t *testing.T) {
	e := newSvcEnv(t, nil)
	a := send(e.app, "l")
	v := a.View()
	// .2 (alice) and .6 (guest) have ccd IPs, .3 is held by a live session of revoked bob-laptop
	mustContain(t, v, "Add limited profile", "VPN IP", "[10.8.0.4", "Everything else is blocked.", "+ add target", "1080")
}

func TestForm_ServiceRefusalShownInForm(t *testing.T) {
	f := &fakePlanner{planErr: errBoom}
	a := send(fakeApp(f), "a")
	a = typeText(a, "carol-pad")
	a = send(a, "enter")
	if a.form == nil {
		t.Fatal("form closed on a refused plan")
	}
	mustContain(t, a.View(), "boom")
}

func TestAddForm_PlansAddWithDays(t *testing.T) {
	f := &fakePlanner{plan: samplePlan()}
	a := send(fakeApp(f), "a")
	a = typeText(a, "carol-pad")
	a = send(a, "tab", "backspace", "backspace", "backspace", "backspace")
	a = typeText(a, "30")
	a = send(a, "enter")
	if len(f.plans) != 1 || f.plans[0] != "add" || f.lastArgs[0] != "carol-pad" || f.lastArgs[1] != 30 {
		t.Errorf("plans %v args %v", f.plans, f.lastArgs)
	}
	// days out of range
	f2 := &fakePlanner{plan: samplePlan()}
	b := send(fakeApp(f2), "a")
	b = typeText(b, "carol-pad")
	b = send(b, "tab", "backspace", "backspace", "backspace", "backspace")
	b = typeText(b, "0")
	b = send(b, "enter")
	mustContain(t, b.View(), "days must be")
	if len(f2.plans) != 0 {
		t.Error("planned with bad days")
	}
}

func TestEditForm_ToggleToFullAndLimited(t *testing.T) {
	f := &fakePlanner{plan: samplePlan()}
	a := fakeApp(f)
	a = send(a, "2", "j", "j", "e") // guest-tablet (limited)
	mustContain(t, a.View(), "Change access: guest-tablet", "192.0.2.50", "Everything else is blocked.")
	a = send(a, "space") // toggle to full
	if strings.Contains(a.View(), "Everything else is blocked.") {
		t.Error("blocked note shown for full access")
	}
	a = send(a, "enter")
	acc := f.lastArgs[1].(model.Access)
	if f.plans[0] != "edit" || f.lastArgs[0] != "guest-tablet" || acc.Limited {
		t.Errorf("edit args %v", f.lastArgs)
	}
}

func TestEditForm_PrefilledTargetsSubmitUnchanged(t *testing.T) {
	f := &fakePlanner{plan: samplePlan()}
	a := send(fakeApp(f), "2", "j", "j", "e", "enter")
	acc := f.lastArgs[1].(model.Access)
	if !acc.Limited || len(acc.Targets) != 1 || acc.Targets[0].Label != "nas" || acc.Targets[0].Ports[0] != 443 {
		t.Errorf("access %+v", acc)
	}
	_ = a
}

func TestEditForm_FullToLimitedNeedsTarget(t *testing.T) {
	f := &fakePlanner{plan: samplePlan()}
	a := send(fakeApp(f), "2", "e", "space", "enter") // alice-phone: full -> limited, empty row
	mustContain(t, a.View(), "not an IPv4 address")
	if len(f.plans) != 0 {
		t.Error("planned with an empty target row")
	}
}

func TestForm_AddAndDeleteRows(t *testing.T) {
	a := send(fakeApp(&fakePlanner{}), "l")
	a = send(a, "tab", "tab", "tab", "tab", "tab", "tab", "tab", "tab", "tab") // to "+ add target"
	a = send(a, "enter")                                                       // adds row 2, focus on it
	if len(a.form.targets) != 2 {
		t.Fatalf("rows = %d", len(a.form.targets))
	}
	a = send(a, "ctrl+d")
	if len(a.form.targets) != 1 {
		t.Errorf("rows after ctrl+d = %d", len(a.form.targets))
	}
}

func TestForm_EscCancels(t *testing.T) {
	f := &fakePlanner{}
	a := send(fakeApp(f), "l", "esc")
	if a.form != nil || len(f.plans) != 0 {
		t.Error("esc did not cancel")
	}
}

func formText(a *app) string {
	lines, _ := a.form.view()
	return strings.Join(lines, "\n")
}

func TestLimitedForm_TargetBlocksHaveHeadersAndSeparator(t *testing.T) {
	a := send(fakeApp(&fakePlanner{plan: samplePlan()}), "l")
	a = fillLimited(a, "dave", "192.0.2.10", "tcp", "443", "")
	a = send(a, "tab") // + add target
	a = send(a, "enter")
	txt := formText(a)
	mustContain(t, txt, "Target 1", "Target 2")
	i1, i2 := strings.Index(txt, "Target 1"), strings.Index(txt, "Target 2")
	if i1 < 0 || i2 < i1 || !strings.Contains(txt[i1:i2], "\n\n") {
		t.Errorf("no blank separator between target blocks:\n%s", txt)
	}
}

func TestLimitedForm_PortsPlaceholder(t *testing.T) {
	a := send(fakeApp(&fakePlanner{plan: samplePlan()}), "l")
	mustContain(t, formText(a), "e.g. 443,8443,22 (empty = all ports)", "tcp/udp (empty = any; tcp if ports given)")
	a = fillLimited(a, "dave", "192.0.2.10", "", "443", "")
	txt := formText(a)
	if strings.Contains(txt, "e.g. 443,8443,22") {
		t.Errorf("placeholder shown with ports filled:\n%s", txt)
	}
}

func TestLimitedForm_BlankProtoWithPortsDefaultsToTCP(t *testing.T) {
	f := &fakePlanner{plan: samplePlan()}
	a := send(fakeApp(f), "l")
	a = fillLimited(a, "dave", "192.0.2.10", "", "443, 8443 ,22", "")
	fm := a.form
	a = send(a, "enter")
	if len(f.plans) != 1 {
		t.Fatalf("plans=%v form err=%q", f.plans, fm.err)
	}
	ts := f.lastArgs[3].([]model.Target)
	if ts[0].Proto != "tcp" || len(ts[0].Ports) != 3 {
		t.Errorf("targets %+v", ts)
	}
	if fm.targets[0].proto.val != "tcp" {
		t.Errorf("proto field = %q", a.form.targets[0].proto.val)
	}
}

func TestParsePorts_SpacesAroundCommas(t *testing.T) {
	got, err := parsePorts("443, 8443 ,22")
	if err != nil || len(got) != 3 || got[0] != 443 || got[1] != 8443 || got[2] != 22 {
		t.Errorf("got %v %v", got, err)
	}
}

func TestAddForms_Password(t *testing.T) {
	const pw = "s3cret: word"
	for _, tc := range []struct {
		key  string
		tabs int // from Name to Password
		plan string
		arg  int
	}{{"a", 2, "add", 2}, {"l", 3, "addLimited", 4}} {
		t.Run(tc.plan, func(t *testing.T) {
			f := &fakePlanner{plan: samplePlan()}
			a := typeText(send(fakeApp(f), tc.key), "carol-pad")
			mustContain(t, formText(a), "optional (empty = no password)")
			for range tc.tabs {
				a = send(a, "tab")
			}
			a = typeText(a, pw)
			a = send(a, "tab")
			a = typeText(a, "other")
			if tc.key == "l" {
				a = send(a, "tab")
				a = typeText(a, "192.0.2.50")
			}
			fm := a.form
			a = send(a, "enter")
			mustContain(t, a.View(), "the passwords are not the same", "••••")
			if len(f.plans) != 0 || &fm.repeat != fm.slots()[fm.cursor].f {
				t.Fatalf("plans %v, cursor %d", f.plans, fm.cursor)
			}
			a = send(a, "ctrl+u")
			a = typeText(a, pw)
			if v := a.View(); strings.Contains(v, "s3cret") || strings.Contains(v, "other") {
				t.Fatalf("password shown:\n%s", v)
			}
			a = send(a, "enter")
			if len(f.plans) != 1 || f.plans[0] != tc.plan || f.lastArgs[tc.arg] != pw {
				t.Fatalf("plans %v args %v", f.plans, f.lastArgs)
			}
		})
	}
}

func TestAddForm_RejectsBadPassword(t *testing.T) {
	f := &fakePlanner{plan: samplePlan()}
	a := typeText(send(fakeApp(f), "a"), "carol-pad")
	a = typeText(send(a, "tab", "tab"), "abc")
	a = typeText(send(a, "tab"), "abc")
	a = send(a, "enter")
	mustContain(t, a.View(), "password must be 4 to 1024 characters")
	if len(f.plans) != 0 {
		t.Error("planned with a short password")
	}
}
