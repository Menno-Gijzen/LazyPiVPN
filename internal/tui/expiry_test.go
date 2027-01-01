package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
)

// expiryApp selects guest-tablet, whose certificate ends left from now.
func expiryApp(left time.Duration) *app {
	s := fixtureSnap()
	a := newTestApp(s)
	s.Profiles[2].Expires = a.now().Add(left)
	return press(a, "down")
}

func TestExpiry_ListAndDetails(t *testing.T) {
	const day = 24 * time.Hour
	for _, c := range []struct {
		name    string
		left    time.Duration
		row     string
		details []string
	}{
		{"expired", -time.Hour, "! guest-tablet [expired] [limited]", []string{"Status    expired", "(expired)"}},
		{"this very moment", 0, "! guest-tablet [expired] [limited]", []string{"Status    expired"}},
		{"last day", time.Hour, "○ guest-tablet [<1d left] [limited]", []string{"Status    idle", "(less than a day left)"}},
		{"one day", day, "○ guest-tablet [1d left] [limited]", []string{"(1 day left)"}},
		{"30 days", 30 * day, "○ guest-tablet [30d left] [limited]", []string{"Status    idle", "(30 days left)"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			mustContain(t, ansi.Strip(expiryApp(c.left).View()), append(c.details, c.row)...)
		})
	}
}

func TestExpiry_NoWarningLongBefore(t *testing.T) {
	v := ansi.Strip(expiryApp(30*24*time.Hour + time.Second).View())
	mustContain(t, v, "○ guest-tablet [limited]")
	if strings.Contains(v, "left") || strings.Contains(v, "expired") {
		t.Errorf("warned more than 30 days ahead\n%s", v)
	}
}

func TestExpiry_RevokedStaysRevoked(t *testing.T) {
	s := fixtureSnap()
	a := newTestApp(s)
	s.Profiles[1].Expires = a.now().Add(-time.Hour)
	v := ansi.Strip(press(a, "v", "down").View())
	mustContain(t, v, "✗ bob-laptop", "Status    revoked")
	if strings.Contains(v, "expired") {
		t.Errorf("revoked profile shown as expired\n%s", v)
	}
}

// A session outlives its certificate until the next TLS renegotiation.
func TestExpiry_ConnectedAndExpired(t *testing.T) {
	s := fixtureSnap()
	a := newTestApp(s)
	s.Profiles[0].Expires = a.now().Add(-time.Hour)
	mustContain(t, ansi.Strip(a.View()), "● alice-phone [expired]", "Status    connected, certificate expired")
}

func TestExpiry_ExpiredOffersNoRestore(t *testing.T) {
	a := expiryApp(-time.Hour)
	if v := ansi.Strip(a.View()); strings.Contains(v, "restore") {
		t.Errorf("restore offered for an expired profile\n%s", v)
	}
	if _, ok := a.hintFor("o"); ok {
		t.Error("o works on an expired profile")
	}
	if _, ok := expiryApp(time.Hour).hintFor("o"); !ok {
		t.Error("o missing on a profile that has not expired")
	}
}
