package tui

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

const alicePath = "/home/pi/ovpns/alice-phone.ovpn"

var lan = netip.MustParseAddr("192.0.2.10")

func TestScpCommand_EnvWins(t *testing.T) {
	got := ScpCommand("pi@192.0.2.10", "other", netip.MustParseAddr("192.0.2.99"), alicePath)
	if want := "scp pi@192.0.2.10:/home/pi/ovpns/alice-phone.ovpn ."; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestScpCommand_Default(t *testing.T) {
	got := ScpCommand("", "pi", lan, alicePath)
	if want := "scp pi@192.0.2.10:/home/pi/ovpns/alice-phone.ovpn ."; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestScpCommand_Unsafe(t *testing.T) {
	for _, c := range []struct {
		target, user, path string
		ip                 netip.Addr
	}{
		{"", "pi", "/home/pi/my file.ovpn", lan},
		{"", "pi", "/home/pi/a;rm -rf x.ovpn", lan},
		{"", "pi", "/home/pi/$(x).ovpn", lan},
		{"pi@host; id", "", alicePath, lan},
		{"-oProxyCommand=x", "", alicePath, lan},
		{"", "p i", alicePath, lan},
		{"", "pi", "relative.ovpn", lan},
		{"", "pi", "-evil.ovpn", lan},
		{"", "pi", alicePath, netip.Addr{}}, // no target at all
		{"", "", alicePath, lan},
	} {
		if got := ScpCommand(c.target, c.user, c.ip, c.path); got != "" {
			t.Errorf("%+v: want empty, got %q", c, got)
		}
	}
}

// pemKey is the PEM label, split so secret scanners do not flag the fake key.
const pemKey = "PRIVATE " + "KEY"

func fakeOvpn(n int) []byte {
	return []byte("client\n-----BEGIN " + pemKey + "-----\nFAKE\n" + strings.Repeat("FAKEFAKEFAKE\n", n) + "-----END " + pemKey + "-----\n")
}

func TestQR_TooLarge(t *testing.T) {
	_, err := qrLines(bytes.Repeat([]byte("A"), 10*1024))
	if err != errQRTooLarge {
		t.Fatalf("err = %v", err)
	}
	a := scpApp(map[string][]byte{alicePath: bytes.Repeat([]byte("A"), 10*1024)})
	a = press(a, "2", "k", "q")
	mustContain(t, ansi.Strip(a.View()), "Too large for a QR code — use c (scp) instead.")
}

func TestQR_Small(t *testing.T) {
	lines, err := qrLines(fakeOvpn(2))
	if err != nil || len(lines) < 10 {
		t.Fatalf("lines=%d err=%v", len(lines), err)
	}
	for _, l := range lines {
		if strings.ContainsAny(ansi.Strip(l), "ABCDEFGHIJ") {
			t.Fatal("qr must contain only block chars")
		}
	}
}

func scpApp(files map[string][]byte) *app {
	a := newTestApp(fixtureSnap())
	a.pl = &fakePlanner{}
	a.env = ClientEnv{InstallUser: "pi", LANIP: func() netip.Addr { return lan },
		ReadFile: func(p string) ([]byte, error) {
			if b, ok := files[p]; ok {
				return b, nil
			}
			return nil, errBoom
		}}
	return a
}

func TestQR_ViewWarnsAndAnyKeyCloses(t *testing.T) {
	a := scpApp(map[string][]byte{alicePath: fakeOvpn(1)})
	a.h = 80
	a = press(a, "2", "k", "q")
	v := ansi.Strip(a.View())
	mustContain(t, v, "private key", "any key")
	a = press(a, "z")
	if a.qr != nil {
		t.Fatal("qr view still open")
	}
}

func TestQR_ReadError(t *testing.T) {
	a := scpApp(nil)
	a = press(a, "2", "k", "q")
	mustContain(t, ansi.Strip(a.View()), "Cannot show QR code")
}

func TestScpDialogAndClipboard(t *testing.T) {
	var buf bytes.Buffer
	old := clipboardOut
	clipboardOut = &buf
	defer func() { clipboardOut = old }()
	a := scpApp(nil)
	a = press(a, "2", "k")
	cmd := sendCmd(a, "c")
	mustContain(t, ansi.Strip(a.View()), "scp pi@192.0.2.10:"+alicePath+" .",
		"Copied (if your terminal supports it). After copying, press x to remove the file from the Pi.")
	if cmd == nil {
		t.Fatal("want clipboard cmd")
	}
	cmd()
	if !strings.HasPrefix(buf.String(), "\x1b]52;") || !strings.Contains(buf.String(), "c;") {
		t.Fatalf("no OSC 52: %q", buf.String())
	}
	if a = press(a, "x"); a.dlg != nil {
		t.Fatal("dialog should close on any key (and not start a plan)")
	}
}

func TestScpDialog_NoSafeCommand(t *testing.T) {
	a := scpApp(nil)
	a.env.InstallUser, a.env.LANIP = "", func() netip.Addr { return netip.Addr{} }
	a = press(a, "2", "k")
	if cmd := sendCmd(a, "c"); cmd != nil {
		t.Fatal("no clipboard write on failure")
	}
	mustContain(t, ansi.Strip(a.View()), "can't build a safe scp command", "LAZYPIVPN_SSH_TARGET")
}

func TestCQ_HiddenWithoutOvpn(t *testing.T) {
	a := scpApp(nil)
	a = press(a, "2", "j", "j") // guest-tablet: no .ovpn
	if cmd := sendCmd(a, "c"); cmd != nil || a.dlg != nil {
		t.Fatal("c must be hidden")
	}
	if press(a, "q").qr != nil {
		t.Fatal("q must be hidden")
	}
}

func TestRemoveOvpn_UsesPlanAndDetails(t *testing.T) {
	f := &fakePlanner{}
	a := scpApp(nil)
	a.pl = f
	a = press(a, "2", "k", "x")
	if len(f.plans) != 1 || f.plans[0] != "removeOvpn" {
		t.Fatalf("plans=%v", f.plans)
	}
	s := fixtureSnap()
	s.Profiles[0].OvpnPath = ""
	b := newTestApp(s)
	b = press(b, "2", "k")
	mustContain(t, ansi.Strip(b.View()), "File", "not on the Pi", "press o to restore it")
}

func TestRestoreOvpn_OnlyWhenFileIsMissing(t *testing.T) {
	f := &fakePlanner{plan: samplePlan()}
	a := scpApp(nil)
	a.pl = f
	a = press(a, "2", "k", "o") // has an .ovpn
	if len(f.plans) != 0 || a.dlg != nil {
		t.Fatalf("o must be hidden: plans=%v", f.plans)
	}
	a = press(a, "j", "j") // guest-tablet: no .ovpn
	mustContain(t, ansi.Strip(a.View()), "restore .ovpn")
	a = press(a, "o")
	if len(f.plans) != 1 || f.plans[0] != "restoreOvpn" || f.lastArgs[0] != "guest-tablet" {
		t.Fatalf("plans=%v args=%v", f.plans, f.lastArgs)
	}
	if a.dlg == nil || a.dlg.kind != dlgPreview || f.applies != 0 {
		t.Fatal("o must open a preview and apply nothing")
	}
}
