package tui

import (
	"os"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

func failedAdd(exists bool) (*app, *fakePlanner) {
	plan := samplePlan()
	plan.AddsLimited = "carol-pad"
	f := &fakePlanner{plan: plan, applyDone: 1, applyErr: errBoom}
	a := openPreviewFor(f)
	if exists {
		f.snap.Profiles = append(append([]model.Profile(nil), f.snap.Profiles...), model.Profile{Name: "carol-pad"})
	}
	drain(a, sendCmd(a, "enter"))
	return a, f
}

func TestFailedLimitedAdd_OffersRevoke(t *testing.T) {
	a, f := failedAdd(true)
	mustContain(t, flat(a.View()), "boom", "carol-pad exists, but its limits are not complete", "Press d to revoke it")
	a = send(a, "d")
	if a.dlg == nil || a.dlg.kind != dlgConfirm || f.plans[len(f.plans)-1] != "revoke" || f.applies != 1 {
		t.Fatalf("dlg=%+v plans=%v applies=%d", a.dlg, f.plans, f.applies)
	}
	a, f = failedAdd(true)
	n := len(f.plans)
	if a = send(a, "enter"); a.dlg != nil || len(f.plans) != n {
		t.Error("another key must only close the message")
	}
}

func TestFailedLimitedAdd_NoOfferWithoutProfile(t *testing.T) {
	a, f := failedAdd(false)
	if strings.Contains(flat(a.View()), "limits are not complete") {
		t.Error("offers to revoke a profile that does not exist")
	}
	n := len(f.plans)
	if send(a, "d"); len(f.plans) != n {
		t.Error("d planned a revoke")
	}
}

func TestRemoveOvpn_TextIsHonest(t *testing.T) {
	s := fixtureSnap()
	s.Profiles[0].OvpnPath = ""
	v := press(newTestApp(s), "2", "k").View()
	mustContain(t, v, "PiVPN keeps a copy in its easy-rsa folder")
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"only be recreated by adding", "cannot reorder them away"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("README still says %q", bad)
		}
	}
}
