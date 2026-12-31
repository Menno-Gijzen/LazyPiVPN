package tui

import (
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/core"
)

func TestDisconnect_PreviewsThenApplies(t *testing.T) {
	f := &fakePlanner{plan: samplePlan(), applyDone: 3}
	a := fakeApp(f)
	a.focus = 3
	name := a.selected().Name
	send(a, "D")
	if len(f.plans) != 1 || f.plans[0] != "disconnect" || f.lastArgs[0] != name {
		t.Fatalf("plans = %q %v", f.plans, f.lastArgs)
	}
	if a.dlg == nil || a.dlg.kind != dlgPreview || !strings.Contains(a.View(), "can reconnect") {
		t.Fatalf("no preview with the reconnect note:\n%s", a.View())
	}
	if f.applies != 0 {
		t.Fatal("applied before Enter")
	}
	drain(a, sendCmd(a, "enter"))
	if f.applies != 1 {
		t.Errorf("applies = %d", f.applies)
	}
}

func TestDisconnect_IgnoredWithoutSession(t *testing.T) {
	f := &fakePlanner{plan: samplePlan()}
	a := fakeApp(f)
	a.focus = 2
	for i, p := range a.visibleProfiles() {
		if p.Session == nil {
			a.sel[1] = i
			send(a, "D")
			if len(f.plans) != 0 {
				t.Errorf("planned for idle %s", p.Name)
			}
			return
		}
	}
	t.Fatal("fixture has no idle profile")
}

func TestDisconnect_ShowsSetupWhenOff(t *testing.T) {
	f := &fakePlanner{planErr: &core.ManagementSetupError{ServerConf: "/etc/openvpn/server.conf", Unit: "openvpn@server"}}
	a := fakeApp(f)
	a.focus = 3
	send(a, "D")
	v := a.View()
	for _, want := range []string{"management /run/openvpn-mgmt.sock unix", "management-client-user root", "sudo systemctl restart openvpn@server"} {
		if !strings.Contains(v, want) {
			t.Errorf("setup text lacks %q:\n%s", want, v)
		}
	}
}
