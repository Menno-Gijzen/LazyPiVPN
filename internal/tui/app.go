// Package tui is the Bubble Tea front end.
package tui

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/core"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

const (
	refreshEvery = 5 * time.Second
	fetchTimeout = 60 * time.Second
)

type snapshotMsg struct {
	core.Snapshot
	err error
	gen int // see app.gen
}

type tickMsg struct{}

// SignalMsg reports SIGINT, SIGTERM or SIGHUP (main delivers them; Bubble
// Tea's own handler is off). Outside an apply the program quits; during an
// apply the quit waits until the apply has finished, so a plan is never cut
// off halfway.
type SignalMsg struct{}

const applyWait = "applying — please wait"

type app struct {
	fetch    func(context.Context) (core.Snapshot, error)
	force    func(context.Context) (core.Snapshot, error) // manual refresh: bypasses the journal cache
	snap     core.Snapshot
	loaded   bool
	err      error
	inflight bool
	// pendingForce: `r` pressed during a refresh; one forced refresh runs when it ends.
	pendingForce bool

	now   func() time.Time
	w, h  int
	focus int    // 1..3
	sel   [3]int // selected row per panel (index 1 = profiles, 2 = connected)
	help  bool
	// showRevoked: list revoked profiles in the Profiles panel (hidden by default).
	showRevoked bool
	notice      string

	pl         planner
	form       *form
	dlg        *dialog
	env        ClientEnv // scp command / QR (see qr.go)
	qr         *qrView
	sett       *SettingsEnv // nil = no settings screen
	set        *settings    // open settings screen
	applying   bool
	applyTitle string
	spin       int
	applyWG    *sync.WaitGroup // running applies/saves; see WaitApply
	// waitNote: quit was asked for during an apply (shown, ignored).
	waitNote bool
	// quitAfterApply: a signal arrived during an apply; quit when it ends.
	quitAfterApply bool
	// gen invalidates refreshes that started before an apply finished.
	gen int

	zones     []zone    // clickable parts of the last frame (see mouse.go)
	dlgOpened time.Time // when a click last opened a dialog
}

// New returns the root model.
func New(s *core.Service, opts ...Option) tea.Model {
	a := newApp(s.Snapshot)
	a.force, a.pl = s.SnapshotForce, s
	for _, o := range opts {
		o(a)
	}
	return a
}

// WithClock replaces time.Now; the demo shows a fixed moment.
func WithClock(now func() time.Time) Option { return func(a *app) { a.now = now } }

func newApp(fetch func(context.Context) (core.Snapshot, error)) *app {
	return &app{fetch: fetch, force: fetch, focus: 2, now: time.Now, applyWG: &sync.WaitGroup{}}
}

func (a *app) Init() tea.Cmd { return tea.Batch(a.startFetch(false), tick()) }

func tick() tea.Cmd { return tea.Tick(refreshEvery, func(time.Time) tea.Msg { return tickMsg{} }) }

// startFetch runs Snapshot off the UI goroutine. It returns nil while a
// refresh is already in flight, so refreshes never stack.
func (a *app) startFetch(force bool) tea.Cmd {
	if a.applying || a.inflight {
		return nil
	}
	a.inflight = true
	fetch, gen := a.fetch, a.gen
	if force {
		fetch = a.force
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
		defer cancel()
		s, err := fetch(ctx)
		return snapshotMsg{Snapshot: s, err: err, gen: gen}
	}
}

func (a *app) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch m := msg.(type) {
	case tea.WindowSizeMsg:
		a.w, a.h = m.Width, m.Height
	case tickMsg:
		return a, tea.Batch(a.startFetch(false), tick())
	case snapshotMsg:
		a.inflight = false
		if m.gen == a.gen {
			if m.err != nil {
				a.err = m.err
			} else {
				a.takeSnapshot(m.Snapshot)
			}
		}
		if a.pendingForce && !a.applying {
			a.pendingForce = false
			return a, a.startFetch(true)
		}
	case SignalMsg:
		if a.applying {
			a.waitNote, a.quitAfterApply = true, true
			return a, nil
		}
		return a, tea.Quit
	case applyDoneMsg:
		a.applyDone(m)
		a.dlgOpened = a.now() // the click that applied may have been a double-click
		return a, a.afterApply()
	case settingsDoneMsg:
		a.settingsDone(m)
		a.dlgOpened = a.now() // the click that applied may have been a double-click
		return a, a.afterApply()
	case spinMsg:
		if a.applying {
			a.spin++
			return a, spin()
		}
	case tea.KeyMsg:
		return a.key(m)
	case tea.MouseMsg:
		return a.mouse(m)
	}
	return a, nil
}

// afterApply ends the apply state: quit if a signal arrived meanwhile.
func (a *app) afterApply() tea.Cmd {
	a.waitNote = false
	if a.quitAfterApply {
		return tea.Quit
	}
	return nil
}

// WaitApply blocks until every apply or settings save the model (as
// returned by tea.Program.Run) started has finished. main calls it after
// the program ends, so a terminal hang-up never cuts a plan off halfway.
func WaitApply(m tea.Model) {
	if a, ok := m.(*app); ok && a.applyWG != nil {
		a.applyWG.Wait()
	}
}

// takeSnapshot installs a fresh snapshot and keeps the same profiles selected.
func (a *app) takeSnapshot(snap core.Snapshot) {
	names := [2]string{}
	for i, panel := range []int{2, 3} {
		if p := a.profileAt(panel); p != nil {
			names[i] = p.Name
		}
	}
	a.err, a.snap, a.loaded = nil, snap, true
	a.clamp()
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
}

func (a *app) key(m tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := m.String()
	if a.applying { // keys are ignored while changes are being applied
		if k == "ctrl+c" || k == "Q" {
			a.waitNote = true
		}
		return a, nil
	}
	if k == "ctrl+c" {
		return a, tea.Quit
	}
	if a.qr != nil { // any key closes the QR view
		a.qr = nil
		return a, nil
	}
	if a.dlg != nil {
		return a.dialogKey(m)
	}
	if a.set != nil {
		submit, cancel := a.set.key(m)
		switch {
		case cancel:
			a.set = nil
		case submit:
			a.submitSettings()
		}
		return a, nil
	}
	if a.form != nil {
		submit, cancel := a.form.key(m)
		switch {
		case cancel:
			a.form = nil
		case submit:
			a.submitForm()
		}
		return a, nil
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
	case "v":
		a.toggleRevoked()
	case "r":
		if a.inflight {
			a.pendingForce = true
			return a, nil
		}
		return a, a.startFetch(true)
	case "s":
		a.openSettings()
	case "F":
		if (a.hooksMissing() || a.crlUnreadable() || a.limitsStale()) && a.pl != nil {
			a.planThenPreview(a.pl.PlanRepairHooks)
		}
	case "T":
		if a.takeoverCount() > 0 && a.pl != nil {
			a.startTakeover()
		}
	default:
		if _, ok := a.hintFor(k); !ok || a.pl == nil {
			break
		}
		p := a.selected()
		switch k {
		case "a", "l":
			a.openAddForm(k == "l")
		case "e":
			a.openEditForm(*p)
		case "d":
			a.startRevoke(p.Name)
		case "D":
			a.startDisconnect(p.Name)
		case "x":
			name := p.Name
			a.planThenPreview(func() (model.Plan, error) { return a.pl.PlanRemoveOvpn(name) })
		case "o":
			name := p.Name
			a.planThenPreview(func() (model.Plan, error) { return a.pl.PlanRestoreOvpn(name) })
		case "c":
			return a, a.startScp(*p)
		case "q":
			a.startQR(*p)
		}
	}
	return a, nil
}

func (a *app) rows() int {
	switch a.focus {
	case 2:
		return len(a.visibleProfiles())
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
	a.sel[1] = max(0, min(a.sel[1], len(a.visibleProfiles())-1))
	a.sel[2] = max(0, min(a.sel[2], len(connected(a.snap.Profiles))-1))
}

// selected is the profile under the cursor of the focused panel, or nil.
func (a *app) selected() *model.Profile { return a.profileAt(a.focus) }

func (a *app) listFor(panel int) []model.Profile {
	switch panel {
	case 2:
		return a.visibleProfiles()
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

// visibleProfiles is the Profiles panel's list: revoked ones only on request.
func (a *app) visibleProfiles() []model.Profile {
	if a.showRevoked {
		return a.snap.Profiles
	}
	out := make([]model.Profile, 0, len(a.snap.Profiles))
	for _, p := range a.snap.Profiles {
		if !p.Revoked {
			out = append(out, p)
		}
	}
	return out
}

func (a *app) revokedCount() int {
	n := 0
	for _, p := range a.snap.Profiles {
		if p.Revoked {
			n++
		}
	}
	return n
}

// toggleRevoked flips revoked visibility. The selected profile stays selected
// by name; if it just became hidden, the nearest visible one is selected.
func (a *app) toggleRevoked() {
	all := a.snap.Profiles
	cur := -1 // index of the selection in the full list
	if p := a.profileAt(2); p != nil {
		for i := range all {
			if all[i].Name == p.Name {
				cur = i
			}
		}
	}
	a.showRevoked = !a.showRevoked
	vis := a.visibleProfiles()
	if cur < 0 {
		a.clamp()
		return
	}
	best, bestD := -1, 0
	for j, p := range vis {
		for i := range all {
			if all[i].Name == p.Name {
				if d := max(i-cur, cur-i); best < 0 || d <= bestD { // tie: the later one
					best, bestD = j, d
				}
			}
		}
	}
	if best >= 0 {
		a.sel[1] = best
	}
	a.clamp()
}

// core's warning for a CRL the OpenVPN user cannot read (shown as the F banner).
const crlWarn = "OpenVPN cannot read its CRL"

func (a *app) crlUnreadable() bool {
	if !a.loaded {
		return false
	}
	for _, w := range a.snap.Warnings {
		if strings.HasPrefix(w, crlWarn) {
			return true
		}
	}
	return false
}

// core's warning prefix for limits that do not match the current state.
const limitsWarn = "firewall limits need repair"

func (a *app) limitsStale() bool {
	if !a.loaded {
		return false
	}
	for _, w := range a.snap.Warnings {
		if strings.HasPrefix(w, limitsWarn) {
			return true
		}
	}
	return false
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
	for _, w := range a.snap.Warnings {
		if strings.HasPrefix(w, crlWarn) || strings.HasPrefix(w, limitsWarn) {
			b = append(b, styWarn.Render(w))
		}
	}
	if n := a.takeoverCount(); n > 0 {
		b = append(b, styWarn.Render(fmt.Sprintf("%d hand-written rules can be taken over — press T", n)))
	}
	const maxWarn = 3
	var warns []string
	for _, w := range a.snap.Warnings {
		if strings.HasPrefix(w, "firewall hooks missing") || strings.HasPrefix(w, crlWarn) || strings.HasPrefix(w, limitsWarn) { // shown as the F banner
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

// bar renders the key hints; y is its screen row, where each hint is clickable.
func (a *app) bar(y int) string {
	render := func(h hint) string { return styKey.Render(h.key) + " " + styLabel.Render(h.label) }
	hs := a.hints()
	tail := render(hs[len(hs)-2]) + "  " + render(hs[len(hs)-1]) // ? help, Q quit stay visible
	budget := a.w - lipgloss.Width(tail) - 2
	var parts []string
	used := 0
	at := func(h hint) { a.addKeyZone(used, y, lipgloss.Width(render(h)), h.key) }
	for _, h := range hs[:len(hs)-2] {
		r := render(h)
		if w := lipgloss.Width(r) + 2; used+w > budget && a.w > 0 {
			break
		} else {
			at(h)
			used += w
		}
		parts = append(parts, r)
	}
	for _, h := range hs[len(hs)-2:] {
		at(h)
		used += lipgloss.Width(render(h)) + 2
	}
	return strings.Join(append(parts, tail), "  ")
}

func (a *app) View() string {
	a.zones = a.zones[:0]
	if a.w <= 0 || a.h <= 0 {
		return "loading…"
	}
	if a.help {
		return a.helpView()
	}
	if a.applying {
		note := styDim.Render("keys are ignored until it finishes")
		if a.waitNote {
			note = styWarn.Render(applyWait) + "\n" + note
		}
		return place(a.w, a.h, styInfo.Render(spinFrames[a.spin%len(spinFrames)]+" Applying "+a.applyTitle+"…")+"\n\n"+note)
	}
	if a.qr != nil {
		return a.qrScreen()
	}
	if a.dlg != nil {
		return a.dialogView()
	}
	if a.set != nil {
		body, focus := a.set.view(a.sett.Path)
		return a.modalClick("Settings", body, focus, "enter review · tab/↓ next · shift+tab/↑ back · ctrl+u clear · esc discard", a.set.clickLine)
	}
	if a.form != nil {
		body, focus := a.form.view()
		return a.modalClick(a.form.title(), body, focus, a.form.hint(), a.form.clickLine)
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
	a.panelZones(1, 0, 0, lw, srvH)
	a.panelZones(2, len(a.visibleProfiles()), srvH, lw, profH)
	a.panelZones(3, len(connected(a.snap.Profiles)), srvH+profH, lw, connH)
	lines := []string{joinH(left, right)}
	for i, l := range ban {
		for _, k := range []string{"F", "T"} {
			if strings.Contains(l, "press "+k) {
				a.addKeyZone(0, bodyH+i, min(lipgloss.Width(l), a.w), k)
			}
		}
		lines = append(lines, truncate(l, a.w))
	}
	lines = append(lines, truncate(a.bar(a.h-1), a.w))
	return strings.Join(lines, "\n")
}

func (a *app) helpView() string {
	var b strings.Builder
	b.WriteString(styBold.Render("Help") + "\n\n")
	for _, h := range helpHints {
		fmt.Fprintf(&b, "%s  %s\n", styKey.Render(fmt.Sprintf("%-6s", h.key)), h.label)
	}
	b.WriteString("\n" + styDim.Render("a/l/e/d/D/c/q/x/o only appear when they apply to the selection.") + "\n")
	b.WriteString(styDim.Render("Mouse: click a panel, a row or a key hint; the wheel scrolls. Hold Shift to select text.") + "\n")
	b.WriteString(styDim.Render("Any key closes this help."))
	return place(a.w, a.h, b.String())
}

// submitForm validates the form; only a clean form builds a plan.
func (a *app) submitForm() {
	build := a.form.validate(a.pl)
	if build == nil {
		a.form.focusFirstError()
		return
	}
	p, err := build()
	if err != nil {
		a.form.err = err.Error()
		return
	}
	a.form = nil
	a.openPreview(p, build)
}
