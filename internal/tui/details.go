package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

const (
	dateFmt = "2006-01-02"
	timeFmt = "2006-01-02 15:04"
)

func kv(k, v string) string { return styLabel.Render(fmt.Sprintf("%-10s", k)) + v }

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func (a *app) detailsPanel(w, h int) string {
	var lines []string
	title := "Details"
	if p := a.selected(); p != nil {
		title = "Details: " + p.Name
		lines = a.profileDetails(*p)
	} else if a.focus == 1 {
		title = "Details: server"
		lines = a.serverDetails()
	} else {
		lines = []string{styDim.Render("nothing selected")}
	}
	return box(title, lines, w, h, false)
}

func (a *app) serverDetails() []string {
	if !a.loaded {
		return []string{styDim.Render("loading…")}
	}
	s := a.snap.Server
	state := "stopped"
	if s.Running {
		state = "running"
	}
	return []string{
		kv("State", state),
		kv("Backend", s.Backend),
		kv("Network", s.Network.String()),
		kv("Listen", fmt.Sprintf("%s/%d (%s)", s.Proto, s.Port, s.Dev)),
		kv("Profiles", fmt.Sprintf("%d (%d connected)", len(a.snap.Profiles), len(connected(a.snap.Profiles)))),
	}
}

func (a *app) profileDetails(p model.Profile) []string {
	var l []string
	switch {
	case p.Revoked:
		s := "revoked"
		if !p.RevokedAt.IsZero() {
			s += " on " + p.RevokedAt.Local().Format(dateFmt)
		}
		l = append(l, kv("Status", styDim.Render(s)))
	case p.Session != nil && p.Expired(a.now()):
		// the session lasts until OpenVPN checks the certificate again
		l = append(l, kv("Status", styConnected.Render("connected")+", "+styErr.Render("certificate expired")))
	case p.Session != nil:
		l = append(l, kv("Status", styConnected.Render("connected")))
	case p.Expired(a.now()):
		l = append(l, kv("Status", styErr.Render("expired")))
	default:
		l = append(l, kv("Status", "idle"))
	}
	if p.VPNIP.IsValid() {
		l = append(l, kv("VPN IP", p.VPNIP.String()))
	}
	if !p.Created.IsZero() {
		l = append(l, kv("Created", p.Created.Local().Format(dateFmt)))
	}
	if !p.Expires.IsZero() {
		l = append(l, kv("Expires", p.Expires.Local().Format(dateFmt)+a.expiryNote(p)))
	}
	if s := p.Session; s != nil {
		l = append(l,
			kv("From", s.RealAddr),
			kv("Since", s.Since.Local().Format(timeFmt)),
			kv("Traffic", fmt.Sprintf("↓ %s  ↑ %s", humanBytes(s.BytesIn), humanBytes(s.BytesOut))),
		)
	} else if !p.Revoked {
		l = append(l, kv("Last seen", a.lastSeen(p)))
	}
	l = append(l, kv("Access", accessText(p)))
	for _, t := range p.Access.Targets {
		l = append(l, "  "+targetText(t))
	}
	if p.OvpnPath != "" {
		l = append(l, kv(".ovpn", p.OvpnPath))
	} else if !p.Revoked && !p.Expired(a.now()) {
		// two lines: the details box truncates, it does not wrap
		l = append(l, kv("File", styDim.Render("not on the Pi —")),
			kv("", styDim.Render("press o to restore it")))
	} else {
		l = append(l, kv(".ovpn", styDim.Render("not on the Pi")))
	}
	return l
}

// expiryNote follows the end date of a certificate that needs attention.
func (a *app) expiryNote(p model.Profile) string {
	if p.Revoked {
		return ""
	}
	if p.Expired(a.now()) {
		return " " + styErr.Render("(expired)")
	}
	days, soon := a.expiresSoon(p)
	switch {
	case !soon:
		return ""
	case days == 0:
		return " " + styWarn.Render("(less than a day left)")
	case days == 1:
		return " " + styWarn.Render("(1 day left)")
	}
	return " " + styWarn.Render(fmt.Sprintf("(%d days left)", days))
}

func (a *app) lastSeen(p model.Profile) string {
	if p.LastSeenKnown {
		return p.LastSeen.Local().Format(timeFmt)
	}
	if o := a.snap.OldestLog; !o.IsZero() {
		return "unknown (before " + o.Local().Format(dateFmt) + ")"
	}
	return "unknown"
}

func accessText(p model.Profile) string {
	if p.Revoked {
		return styDim.Render("-")
	}
	if p.LimitsOff {
		return styErr.Render("NOT limited") + " (rules do not match its VPN IP); meant to be:"
	}
	if p.Access.Limited {
		return styLimited.Render("limited") + fmt.Sprintf(" (%d targets)", len(p.Access.Targets))
	}
	return "full"
}

func targetText(t model.Target) string {
	s := t.IP.String()
	if t.Proto != "" {
		s += " " + t.Proto
	}
	if len(t.Ports) > 0 {
		ps := make([]string, len(t.Ports))
		for i, p := range t.Ports {
			ps[i] = fmt.Sprint(p)
		}
		s += " " + strings.Join(ps, ",")
	}
	if t.Label != "" {
		s += " " + styDim.Render("("+t.Label+")")
	}
	return s
}

func (a *app) logPanel(w, h int) string {
	rows := max(h-2, 0)
	ev := append([]model.LogEvent(nil), a.snap.Log...)
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Time.After(ev[j].Time) }) // newest first
	var lines []string
	for i := 0; i < len(ev) && len(lines) < rows; i++ {
		lines = append(lines, logLine(ev[i]))
	}
	if len(lines) == 0 {
		lines = []string{styDim.Render("no events")}
	}
	return box("Log", lines, w, h, false)
}

func logLine(e model.LogEvent) string {
	var mark string
	switch e.Kind {
	case "connect":
		mark = styConnected.Render("▲ connect   ")
	case "disconnect":
		mark = styDim.Render("▼ disconnect")
	default:
		mark = styWarn.Render("▼ " + fmt.Sprintf("%-10s", string(e.Kind)))
	}
	return e.Time.Local().Format(timeFmt) + "  " + mark + "  " + e.Name
}
