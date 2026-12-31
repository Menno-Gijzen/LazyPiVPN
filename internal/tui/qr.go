package tui

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"github.com/aymanbagabas/go-osc52/v2"
	tea "github.com/charmbracelet/bubbletea"
	"rsc.io/qr"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

const (
	scpFooter   = "Copied (if your terminal supports it). After copying, press x to remove the file from the Pi."
	qrTooLarge  = "Too large for a QR code — use c (scp) instead."
	qrSecretMsg = "This screen shows a secret: the .ovpn contains the client's private key. Do not share or screenshot it."
)

var errQRTooLarge = errors.New(qrTooLarge)

// ClientEnv is what the c/q keys need besides the snapshot.
type ClientEnv struct {
	SSHTarget   string // LAZYPIVPN_SSH_TARGET, user@host; wins when set
	InstallUser string // backend install user, used with LANIP otherwise
	LANIP       func() netip.Addr
	ReadFile    func(path string) ([]byte, error)
}

// Option customises New.
type Option func(*app)

// WithClientEnv enables the scp command and QR views.
func WithClientEnv(e ClientEnv) Option { return func(a *app) { a.env = e } }

// safeArg: the scp command is pasted into a shell, so only characters that
// need no quoting are accepted.
var safeArg = regexp.MustCompile(`^[A-Za-z0-9@._:,+/\-]+$`)

// ScpCommand returns `scp <target>:<ovpnPath> .`, or "" when no target is
// known or an argument could not be pasted into a shell safely.
func ScpCommand(sshTarget, installUser string, lanIP netip.Addr, ovpnPath string) string {
	target := sshTarget
	if target == "" {
		if installUser == "" || !lanIP.IsValid() {
			return ""
		}
		target = installUser + "@" + lanIP.String()
	}
	if !safeArg.MatchString(target) || strings.HasPrefix(target, "-") ||
		!safeArg.MatchString(ovpnPath) || !strings.HasPrefix(ovpnPath, "/") {
		return ""
	}
	return "scp " + target + ":" + ovpnPath + " ."
}

// LocalLANIP is the first IPv4 of this machine on a non-virtual interface.
func LocalLANIP() netip.Addr {
	ifs, err := net.Interfaces()
	if err != nil {
		return netip.Addr{}
	}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || virtualIface(ifc.Name) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			if p, err := netip.ParsePrefix(ad.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLinkLocalUnicast() {
				return p.Addr()
			}
		}
	}
	return netip.Addr{}
}

func virtualIface(n string) bool {
	for _, p := range []string{"tun", "tap", "wg", "docker", "br-", "veth", "virbr"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// clipboardOut receives the OSC 52 sequence. Bubble Tea v1 has no raw-output
// command and tea.Printf is a no-op in the alt screen, so the sequence is
// written to stderr (the same terminal) in one small write between frames.
var clipboardOut io.Writer = os.Stderr

func copyToClipboard(s string) tea.Cmd {
	return func() tea.Msg {
		seq := osc52.New(s)
		if os.Getenv("TMUX") != "" {
			seq = seq.Tmux()
		}
		_, _ = seq.WriteTo(clipboardOut)
		return nil
	}
}

// startScp opens the scp dialog and copies the command; nil when it can't.
func (a *app) startScp(p model.Profile) tea.Cmd {
	var lan netip.Addr
	if a.env.LANIP != nil {
		lan = a.env.LANIP()
	}
	cmd := ScpCommand(a.env.SSHTarget, a.env.InstallUser, lan, p.OvpnPath)
	if cmd == "" {
		a.openResult("Cannot copy "+p.Name, true, "can't build a safe scp command",
			"", "Set LAZYPIVPN_SSH_TARGET=user@host in .env, or check that the profile path has no spaces or special characters.")
		return nil
	}
	a.openResult("Copy "+p.Name+" to your computer", false,
		"Run this on the computer that should get the profile:", "", "  "+styKey.Render(cmd), "", styDim.Render(scpFooter))
	return copyToClipboard(cmd)
}

// startQR opens the full-screen QR view of the .ovpn content.
func (a *app) startQR(p model.Profile) {
	if a.env.ReadFile == nil {
		a.openResult("Cannot show QR code", true, "reading the file is not available")
		return
	}
	b, err := a.env.ReadFile(p.OvpnPath)
	if err != nil {
		a.openResult("Cannot show QR code", true, "Cannot show QR code: "+err.Error())
		return
	}
	lines, err := qrLines(b)
	if err != nil {
		a.openResult("QR code for "+p.Name, true, err.Error())
		return
	}
	a.qr = &qrView{name: p.Name, lines: lines}
}

type qrView struct {
	name  string
	lines []string
}

// qrLines renders b as a QR code in half-block characters with a 2-module
// quiet zone; black on white regardless of the terminal theme.
func qrLines(b []byte) ([]string, error) {
	c, err := qr.Encode(string(b), qr.L)
	if err != nil {
		return nil, errQRTooLarge
	}
	const quiet = 2
	dark := func(x, y int) bool {
		x, y = x-quiet, y-quiet
		return x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.Black(x, y)
	}
	n := c.Size + 2*quiet
	var out []string
	for y := 0; y < n; y += 2 {
		var sb strings.Builder
		for x := 0; x < n; x++ {
			fg, bg := 107, 107 // bright white = light module
			if dark(x, y) {
				fg = 30
			}
			if dark(x, y+1) {
				bg = 40
			}
			fmt.Fprintf(&sb, "\x1b[%d;%dm▀", fg, bg)
		}
		sb.WriteString("\x1b[0m")
		out = append(out, sb.String())
	}
	return out, nil
}

func (a *app) qrScreen() string {
	q := a.qr
	if len(q.lines)+4 > a.h || len(q.lines) > 0 && a.w < len(q.lines)*2 {
		return place(a.w, a.h, styWarn.Render("Window too small for this QR code — enlarge it, or use c (scp) instead.")+"\n\n"+styDim.Render("Any key closes this view."))
	}
	body := styWarn.Render(qrSecretMsg) + "\n\n" + strings.Join(q.lines, "\n") + "\n\n" + styDim.Render("QR code for "+q.name+" · any key closes")
	return place(a.w, a.h, body)
}
