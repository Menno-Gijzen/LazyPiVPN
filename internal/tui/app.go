// Package tui is the Bubble Tea front end.
package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"lazypivpn/internal/core"
	"lazypivpn/internal/model"
)

const (
	refreshEvery = 5 * time.Second
	fetchTimeout = 60 * time.Second
)

type snapshotMsg struct {
	core.Snapshot
	err error
}

type tickMsg struct{}

type app struct {
	fetch    func(context.Context) (core.Snapshot, error)
	snap     core.Snapshot
	loaded   bool
	err      error
	inflight bool

	now    func() time.Time
	w, h   int
	focus  int    // 1..3
	sel    [3]int // selected row per panel (index 1 = profiles, 2 = connected)
	help   bool
	notice string
}

// New returns the root model.
func New(s *core.Service) tea.Model { return newApp(s.Snapshot) }

func newApp(fetch func(context.Context) (core.Snapshot, error)) *app {
	return &app{fetch: fetch, focus: 2, now: time.Now}
}

func (a *app) Init() tea.Cmd { return tea.Batch(a.startFetch(), tick()) }

func tick() tea.Cmd { return tea.Tick(refreshEvery, func(time.Time) tea.Msg { return tickMsg{} }) }

// startFetch runs Snapshot off the UI goroutine. It returns nil while a
// refresh is already in flight, so refreshes never stack.
func (a *app) startFetch() tea.Cmd {
	if a.inflight {
		return nil
	}
	a.inflight = true
	fetch := a.fetch
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
		defer cancel()
		s, err := fetch(ctx)
		return snapshotMsg{Snapshot: s, err: err}
	}
}

func (a *app) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch m := msg.(type) {
	case tea.WindowSizeMsg:
		a.w, a.h = m.Width, m.Height
	case tickMsg:
		return a, tea.Batch(a.startFetch(), tick())
	case snapshotMsg:
		a.inflight = false
		if m.err != nil {
			a.err = m.err
			break
		}
		names := [2]string{}
		for i, panel := range []int{2, 3} {
			if p := a.profileAt(panel); p != nil {
				names[i] = p.Name
			}
		}
		a.err, a.snap, a.loaded = nil, m.Snapshot, true
		a.clamp()
		// keep the same profile selected when rows moved
		for i, panel := range []int{2, 3} {
			if names[i] == "" {
				continue
			}
			for j, p := range a.listFor(panel) {
				if p.Name == names[i] {
					a.sel[panel-1] = j
				}
			}
		}
	case tea.KeyMsg:
		return a.key(m)
	}
	return a, nil
}

func (a *app) key(m tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := m.String()
	if k == "ctrl+c" {
		return a, tea.Quit
	}
	if a.help {
		a.help = false
		return a, nil
	}
	a.notice = ""
	switch k {
	case "Q":
		return a, tea.Quit
	case "?":
		a.help = true
	case "tab":
		a.focus = a.focus%3 + 1
	case "1", "2", "3":
		a.focus = int(k[0] - '0')
	case "j", "down":
		a.move(1)
	case "k", "up":
		a.move(-1)
	case "r":
		return a, a.startFetch()
	case "F":
		if a.hooksMissing() {
			a.notice = "repair hooks: not yet implemented"
		}
	case "T":
		if a.takeoverCount() > 0 {
			a.notice = "take over rules: not yet implemented"
		}
	default:
		if h, ok := a.hintFor(k); ok && k != "tab" {
			a.notice = h.label + ": not yet implemented"
		}
	}
	return a, nil
}

func (a *app) rows() int {
	switch a.focus {
	case 2:
		return len(a.snap.Profiles)
	case 3:
		return len(connected(a.snap.Profiles))
	}
	return 0
}

func (a *app) move(d int) {
	n := a.rows()
	if n == 0 {
		return
	}
	i := a.sel[a.focus-1] + d
	a.sel[a.focus-1] = max(0, min(i, n-1))
}

func (a *app) clamp() {
	a.sel[1] = max(0, min(a.sel[1], len(a.snap.Profiles)-1))
	a.sel[2] = max(0, min(a.sel[2], len(connected(a.snap.Profiles))-1))
}

// selected is the profile under the cursor of the focused panel, or nil.
func (a *app) selected() *model.Profile { return a.profileAt(a.focus) }

func (a *app) listFor(panel int) []model.Profile {
	switch panel {
	case 2:
		return a.snap.Profiles
	case 3:
		return connected(a.snap.Profiles)
	}
	return nil
}

func (a *app) profileAt(panel int) *model.Profile {
	list := a.listFor(panel)
	if panel < 1 || panel > 3 {
		return nil
	}
	if i := a.sel[panel-1]; i >= 0 && i < len(list) {
		return &list[i]
	}
	return nil
}

func (a *app) hooksMissing() bool {
	h := a.snap.Hooks
	if !a.loaded || a.hookCheckFailed() {
		return false
	}
	limited := false
	for _, p := range a.snap.Profiles {
		if !p.Revoked && p.Access.Limited {
			limited = true
		}
	}
	return limited && (!h.Forward || (h.DockerUserExists && !h.DockerUser) || !h.Input)
}

// core reports a failed hook check only as a warning with this prefix.
const hookCheckWarn = "cannot check the firewall hooks"

func (a *app) hookCheckFailed() bool {
	for _, w := range a.snap.Warnings {
		if strings.HasPrefix(w, hookCheckWarn) {
			return true
		}
	}
	return false
}

func (a *app) takeoverCount() int {
	n := 0
	for _, c := range a.snap.Takeover {
		n += len(c.Lines)
	}
	return n
}

func (a *app) banner() []string {
	var b []string
	if a.err != nil {
		b = append(b, styErr.Render(fmt.Sprintf("refresh failed: %v", a.err)))
	}
	if a.hooksMissing() {
		b = append(b, styWarn.Render("firewall hooks missing — press F to repair"))
	}
	if n := a.takeoverCount(); n > 0 {
		b = append(b, styWarn.Render(fmt.Sprintf("%d hand-written rules can be taken over — press T", n)))
	}
	const maxWarn = 3
	var warns []string
	for _, w := range a.snap.Warnings {
		if strings.HasPrefix(w, "firewall hooks missing") { // shown as the F banner
			continue
		}
		warns = append(warns, w)
	}
	for i, w := range warns {
		if i == maxWarn {
			b = append(b, styDim.Render(fmt.Sprintf("… and %d more warnings", len(warns)-maxWarn)))
			break
		}
		b = append(b, styWarn.Render("! "+w))
	}
	if a.notice != "" {
		b = append(b, styInfo.Render(a.notice))
	}
	return b
}

func (a *app) bar() string {
	render := func(h hint) string { return styKey.Render(h.key) + " " + styLabel.Render(h.label) }
	hs := a.hints()
	tail := render(hs[len(hs)-2]) + "  " + render(hs[len(hs)-1]) // ? help, Q quit stay visible
	budget := a.w - lipgloss.Width(tail) - 2
	var parts []string
	used := 0
	for _, h := range hs[:len(hs)-2] {
		r := render(h)
		if w := lipgloss.Width(r) + 2; used+w > budget && a.w > 0 {
			break
		} else {
			used += w
		}
		parts = append(parts, r)
	}
	return strings.Join(append(parts, tail), "  ")
}

func (a *app) View() string {
	if a.w <= 0 || a.h <= 0 {
		return "loading…"
	}
	if a.help {
		return a.helpView()
	}
	if a.w < 40 || a.h < 10 {
		return fit("window too small", a.w, a.h)
	}
	ban := a.banner()
	// keep at least 8 rows for the panels
	if maxB := a.h - 1 - 8; len(ban) > maxB {
		ban = ban[:maxB]
	}
	bodyH := a.h - 1 - len(ban)

	lw := a.w * 38 / 100
	rw := a.w - lw
	srvH := 4
	rest := bodyH - srvH
	profH := rest * 60 / 100
	connH := rest - profH
	detH := bodyH * 55 / 100
	logH := bodyH - detH

	left := joinV(
		a.serverPanel(lw, srvH),
		a.profilesPanel(lw, profH),
		a.connectedPanel(lw, connH),
	)
	right := joinV(
		a.detailsPanel(rw, detH),
		a.logPanel(rw, logH),
	)
	lines := []string{joinH(left, right)}
	for _, l := range ban {
		lines = append(lines, truncate(l, a.w))
	}
	lines = append(lines, truncate(a.bar(), a.w))
	return strings.Join(lines, "\n")
}

func (a *app) helpView() string {
	var b strings.Builder
	b.WriteString(styBold.Render("Help") + "\n\n")
	for _, h := range helpHints {
		fmt.Fprintf(&b, "%s  %s\n", styKey.Render(fmt.Sprintf("%-6s", h.key)), h.label)
	}
	b.WriteString("\n" + styDim.Render("a/l/e/d/c/q/x only appear when they apply to the selection.") + "\n")
	b.WriteString(styDim.Render("Any key closes this help."))
	return place(a.w, a.h, b.String())
}
