package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

func truncate(s string, w int) string {
	if w <= 0 {
		return ""
	}
	return ansi.Truncate(s, w, "…")
}

// padTo truncates or right-pads s (ANSI aware) to exactly w cells.
func padTo(s string, w int) string {
	s = truncate(s, w)
	if n := w - lipgloss.Width(s); n > 0 {
		s += strings.Repeat(" ", n)
	}
	return s
}

func joinV(parts ...string) string { return strings.Join(parts, "\n") }

func joinH(l, r string) string { return lipgloss.JoinHorizontal(lipgloss.Top, l, r) }

// fit renders s in a w×h block of spaces.
func fit(s string, w, h int) string {
	rows := make([]string, h)
	for i := range rows {
		rows[i] = strings.Repeat(" ", w)
	}
	if h > 0 {
		rows[0] = padTo(s, w)
	}
	return strings.Join(rows, "\n")
}

func place(w, h int, s string) string {
	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, s)
}

// box draws a w×h bordered panel with the title in the top border.
func box(title string, lines []string, w, h int, focused bool) string {
	if w < 4 || h < 2 {
		return fit("", max(w, 0), max(h, 0))
	}
	bs := borderIdle
	if focused {
		bs = borderFocused
	}
	inner := w - 2
	t := truncate(" "+title+" ", inner-1)
	top := bs.Render("╭─") + styBold.Render(t) + bs.Render(strings.Repeat("─", max(0, inner-1-lipgloss.Width(t)))+"╮")
	rows := []string{top}
	for i := 0; i < h-2; i++ {
		l := ""
		if i < len(lines) {
			l = lines[i]
		}
		rows = append(rows, bs.Render("│")+padTo(l, inner)+bs.Render("│"))
	}
	rows = append(rows, bs.Render("╰"+strings.Repeat("─", inner)+"╯"))
	return strings.Join(rows, "\n")
}

// window returns the first visible row so that sel stays on screen.
func window(n, sel, rows int) int {
	if n <= rows || rows <= 0 {
		return 0
	}
	start := sel - rows/2
	return max(0, min(start, n-rows))
}

func (a *app) serverPanel(w, h int) string {
	var lines []string
	switch {
	case !a.loaded:
		lines = []string{styDim.Render("loading…")}
	default:
		s := a.snap.Server
		state := styErr.Render("✗ stopped")
		if s.Running {
			state = styConnected.Render("● running")
		}
		lines = []string{
			state + " " + styDim.Render(s.Backend),
			fmt.Sprintf("%s %s/%d", s.Network, s.Proto, s.Port),
		}
	}
	return box("[1] Server", lines, w, h, a.focus == 1)
}

func (a *app) profileRow(p model.Profile) string {
	if p.Revoked {
		return styDim.Render("✗ " + p.Name)
	}
	mark := "○"
	switch {
	case p.Session != nil:
		mark = styConnected.Render("●")
	case p.Expired(a.now()):
		mark = styErr.Render("!")
	}
	row := mark + " " + p.Name
	// a narrow panel cuts off the end of the row, so the warnings come first
	if p.LimitsOff {
		return row + limitedTag(p) + a.expiryTag(p)
	}
	return row + a.expiryTag(p) + limitedTag(p)
}

const (
	day = 24 * time.Hour
	// expiryWarning is how long before its end date a certificate gets a warning.
	expiryWarning = 30 * day
)

// expiresSoon returns the whole days left, and whether that needs a warning.
func (a *app) expiresSoon(p model.Profile) (days int, soon bool) {
	left := p.Expires.Sub(a.now())
	return int(left / day), !p.Expires.IsZero() && left > 0 && left <= expiryWarning
}

func (a *app) expiryTag(p model.Profile) string {
	if p.Expired(a.now()) {
		return " " + styErr.Render("[expired]")
	}
	days, soon := a.expiresSoon(p)
	switch {
	case !soon:
		return ""
	case days == 0:
		return " " + styWarn.Render("[<1d left]")
	}
	return " " + styWarn.Render(fmt.Sprintf("[%dd left]", days))
}

func limitedTag(p model.Profile) string {
	if p.LimitsOff {
		return " " + styErr.Render("[NOT limited]")
	}
	if p.Access.Limited {
		return " " + styLimited.Render("[limited]")
	}
	return ""
}

func (a *app) listPanel(title string, ps []model.Profile, panel, w, h int, row func(model.Profile) string) string {
	rows := max(h-2, 0)
	sel := a.sel[panel-1]
	start := window(len(ps), sel, rows)
	var lines []string
	for i := start; i < len(ps) && len(lines) < rows; i++ {
		prefix := "  "
		text := row(ps[i])
		if i == sel && a.focus == panel {
			prefix = styKey.Render("▸ ")
			text = styBold.Render(ansi.Strip(text))
			if ps[i].Revoked {
				text = styDim.Render(ansi.Strip(row(ps[i])))
			}
		}
		lines = append(lines, prefix+text)
	}
	return box(title, lines, w, h, a.focus == panel)
}

func (a *app) profilesPanel(w, h int) string {
	ps := a.visibleProfiles()
	title := fmt.Sprintf("[2] Profiles (%d)", len(ps))
	if !a.showRevoked {
		if n := a.revokedCount(); n > 0 {
			title = fmt.Sprintf("[2] Profiles (%d, %d revoked hidden)", len(ps), n)
		}
	}
	return a.listPanel(title, ps, 2, w, h, a.profileRow)
}

func (a *app) connectedPanel(w, h int) string {
	ps := connected(a.snap.Profiles)
	return a.listPanel(fmt.Sprintf("[3] Connected (%d)", len(ps)), ps, 3, w, h, func(p model.Profile) string {
		dur := ""
		if p.Session != nil {
			dur = " " + styDim.Render(duration(a.now().Sub(p.Session.Since)))
		}
		return styConnected.Render("●") + " " + p.Name + dur
	})
}

func duration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Minute)
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd%02dh", int(d.Hours())/24, int(d.Hours())%24)
}
