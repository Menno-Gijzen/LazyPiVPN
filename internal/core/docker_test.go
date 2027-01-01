package core

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

// Docker was installed after rules.v4 was saved.
func TestPlanAddLimited_SavesDockerJump(t *testing.T) {
	for _, docker := range []bool{true, false} {
		e := newEnv(t, func(root string, resp map[string]sys.FakeResp) {
			if err := os.WriteFile(filepath.Join(root, "etc/iptables/rules.v4"), []byte("*nat\nCOMMIT\n"), 0o640); err != nil {
				t.Fatal(err)
			}
			if !docker {
				resp["iptables -w -S DOCKER-USER"] = absent()
			}
		})
		e.snapshot(t)
		p, err := e.svc.PlanAddLimited("guest-2", 30, "", netip.Addr{}, []model.Target{tgt("192.0.2.30", "")})
		if err != nil {
			t.Fatal(err)
		}
		saved := p.Changes[len(p.Changes)-1].Content
		if got := strings.Contains(saved, ":DOCKER-USER - [0:0]\n") && strings.Contains(saved, "-I DOCKER-USER 1 -i tun0 -j LAZYPIVPN\n"); got != docker {
			t.Errorf("docker=%v, saved:\n%s", docker, saved)
		}
	}
}

// A block saved without the jump is offered for repair.
func TestSnapshot_BlockWithoutDockerJumpIsStale(t *testing.T) {
	e := newEnv(t, func(root string, _ map[string]sys.FakeResp) {
		p := filepath.Join(root, "etc/iptables/rules.v4")
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var keep []string
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.Contains(l, "DOCKER-USER") {
				keep = append(keep, l)
			}
		}
		if err := os.WriteFile(p, []byte(strings.Join(keep, "\n")), 0o640); err != nil {
			t.Fatal(err)
		}
	})
	if w := strings.Join(e.snapshot(t).Warnings, "\n"); !strings.Contains(w, "the saved rules are out of date") {
		t.Errorf("warnings:\n%s", w)
	}
	p, err := e.svc.PlanRepairHooks()
	if err != nil {
		t.Fatal(err)
	}
	if saved := p.Changes[len(p.Changes)-1].Content; !strings.Contains(saved, "-I DOCKER-USER 1 -i tun0 -j LAZYPIVPN\n") {
		t.Errorf("saved:\n%s", saved)
	}
}
