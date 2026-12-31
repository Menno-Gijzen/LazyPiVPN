package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

func withManagement(line string) func(string, map[string]sys.FakeResp) {
	return func(root string, _ map[string]sys.FakeResp) {
		p := filepath.Join(root, "etc/openvpn/server.conf")
		b, err := os.ReadFile(p)
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(p, append(b, "\n"+line+"\n"...), 0o644); err != nil {
			panic(err)
		}
	}
}

func TestPlanDisconnect_AppliesThroughTheSocket(t *testing.T) {
	e := newEnv(t, withManagement("management /run/openvpn-mgmt.sock unix"))
	e.snapshot(t)
	var got []string
	e.svc.SetDisconnector(func(_ context.Context, sock, name string) error {
		got = append(got, sock, name)
		return nil
	})
	p, err := e.svc.PlanDisconnect("alice-phone")
	if err != nil {
		t.Fatal(err)
	}
	calls := len(e.fake.Calls)
	if n, err := e.svc.Apply(context.Background(), p); err != nil || n != 1 {
		t.Fatalf("Apply = %d, %v", n, err)
	}
	if strings.Join(got, " ") != "/run/openvpn-mgmt.sock alice-phone" {
		t.Errorf("disconnector got %q", got)
	}
	if len(e.fake.Calls) != calls {
		t.Errorf("ran commands: %q", e.fake.Calls[calls:])
	}
	if log := e.read(t, "/var/log/lazypivpn.log"); !strings.Contains(log, "Disconnect alice-phone") {
		t.Errorf("not logged: %q", log)
	}
}

func TestPlanDisconnect_NeedsSetup(t *testing.T) {
	for _, tc := range []struct {
		line        string
		unsupported bool
	}{
		{"", false},
		{"management 127.0.0.1 7505", true},
		{"management /run/m.sock unix /etc/openvpn/pw", true},
		{"management m.sock unix", true},
	} {
		e := newEnv(t, withManagement(tc.line))
		e.snapshot(t)
		_, err := e.svc.PlanDisconnect("alice-phone")
		var setup *ManagementSetupError
		if !errors.As(err, &setup) || setup.Unsupported != tc.unsupported {
			t.Errorf("%q: err = %v", tc.line, err)
			continue
		}
		if l := strings.Join(setup.Lines(), "\n"); !strings.Contains(l, "management-client-user root") || !strings.Contains(l, "restart openvpn@server") {
			t.Errorf("%q: setup text = %s", tc.line, l)
		}
	}
}

func TestPlanDisconnect_Refuses(t *testing.T) {
	e := newEnv(t, withManagement("management /run/openvpn-mgmt.sock unix"))
	e.snapshot(t)
	for _, n := range []string{"guest-tablet", "nobody", "../x"} { // idle, unknown, invalid
		if _, err := e.svc.PlanDisconnect(n); err == nil {
			t.Errorf("%s: no error", n)
		}
	}
}
