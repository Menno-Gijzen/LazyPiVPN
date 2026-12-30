package tui

import (
	"strings"
	"testing"
)

func TestRevoked_HiddenByDefault(t *testing.T) {
	v := newTestApp(fixtureSnap()).View()
	mustContain(t, v, "[2] Profiles (2, 1 revoked hidden)", "alice-phone", "guest-tablet")
	if strings.Contains(v, "✗ bob-laptop") {
		t.Errorf("revoked profile listed by default\n%s", v)
	}
}

func TestRevoked_TitleWithoutRevoked(t *testing.T) {
	s := fixtureSnap()
	s.Profiles = append(s.Profiles[:1:1], s.Profiles[2])
	v := newTestApp(s).View()
	mustContain(t, v, "[2] Profiles (2)")
	if strings.Contains(v, "revoked hidden") {
		t.Errorf("hidden note without revoked profiles\n%s", v)
	}
}

func TestRevoked_VToggles(t *testing.T) {
	a := press(newTestApp(fixtureSnap()), "v")
	v := a.View()
	mustContain(t, v, "[2] Profiles (3)", "✗ bob-laptop", "v hide revoked")
	if strings.Contains(v, "revoked hidden") {
		t.Errorf("hidden note while showing\n%s", v)
	}
	a = press(a, "v")
	v = a.View()
	mustContain(t, v, "[2] Profiles (2, 1 revoked hidden)", "v show revoked")
	if strings.Contains(v, "✗ bob-laptop") {
		t.Errorf("revoked still listed\n%s", v)
	}
}

func TestRevoked_SelectionValidAfterToggle(t *testing.T) {
	// select the revoked profile, then hide: nearest visible (guest-tablet) is selected
	a := press(newTestApp(fixtureSnap()), "v", "j")
	if p := a.selected(); p == nil || p.Name != "bob-laptop" {
		t.Fatalf("selected = %v", p)
	}
	a = press(a, "v")
	if p := a.selected(); p == nil || p.Name != "guest-tablet" {
		t.Errorf("after hide selected = %v", p)
	}
	// a visible selection stays on the same profile through toggles
	a = press(a, "v")
	if p := a.selected(); p == nil || p.Name != "guest-tablet" {
		t.Errorf("after show selected = %v", p)
	}
	a = press(a, "v")
	if p := a.selected(); p == nil || p.Name != "guest-tablet" {
		t.Errorf("after hide again selected = %v", p)
	}
}

func TestRevoked_HintOnlyWhenRelevant(t *testing.T) {
	mustContain(t, newTestApp(fixtureSnap()).View(), "v show revoked")
	s := fixtureSnap()
	s.Profiles = s.Profiles[:1]
	if v := newTestApp(s).View(); strings.Contains(v, "revoked") {
		t.Errorf("v hint without revoked profiles\n%s", v)
	}
	mustContain(t, press(newTestApp(fixtureSnap()), "?").View(), "show/hide revoked")
}

func TestRevoked_ConnectedUnaffected(t *testing.T) {
	a := newTestApp(fixtureSnap())
	mustContain(t, a.View(), "[3] Connected (1)")
	mustContain(t, press(a, "v").View(), "[3] Connected (1)")
}
