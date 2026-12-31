package tui

import (
	"os"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

func TestLimitsOff_ShownAndRepairable(t *testing.T) {
	f := &fakePlanner{plan: samplePlan()}
	a := fakeApp(f)
	a = send(a, "F")
	if len(f.plans) != 0 {
		t.Fatal("F works although nothing needs repair")
	}
	for i := range a.snap.Profiles {
		if a.snap.Profiles[i].Name == "guest-tablet" {
			a.snap.Profiles[i].LimitsOff = true
		}
	}
	a.snap.Warnings = []string{limitsWarn + ": guest-tablet is NOT limited; press F to repair"}
	v := a.View()
	mustContain(t, v, "guest-tablet [NOT limited]", "press F to repair")
	if strings.Contains(v, "guest-tablet [limited]") || strings.Contains(v, "! "+limitsWarn) {
		t.Errorf("view:\n%s", v)
	}
	send(a, "F")
	if len(f.plans) != 1 || f.plans[0] != "repair" {
		t.Fatalf("plans %v", f.plans)
	}
}

func TestPreview_VerifyStep(t *testing.T) {
	l := strings.Join(changeLines(model.Plan{Changes: []model.Change{
		{Kind: "verify", Args: []string{"x"}, Path: "/etc/openvpn/crl.pem", Summary: "Check it"}}}), "\n")
	mustContain(t, l, "Check it", "easy-rsa index and /etc/openvpn/crl.pem", "stops here")
}

func TestLimitsWarnPrefixMatchesCore(t *testing.T) {
	b, err := os.ReadFile("../core/limits.go")
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, string(b), `limitsWarnPrefix = "`+limitsWarn+`"`)
}
