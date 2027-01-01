package tui

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/access"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/core"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

// planner is what the UI needs from core.Service (a fake in tests).
type planner interface {
	PlanAdd(name string, days int, password string) (model.Plan, error)
	PlanAddLimited(name string, days int, password string, ip netip.Addr, targets []model.Target) (model.Plan, error)
	PlanEditAccess(name string, a model.Access) (model.Plan, error)
	PlanRevoke(name string) (model.Plan, error)
	PlanRemoveOvpn(name string) (model.Plan, error)
	PlanRestoreOvpn(name string) (model.Plan, error)
	PlanDisconnect(name string) (model.Plan, error)
	PlanRepairHooks() (model.Plan, error)
	PlanTakeover(c access.Candidate) (model.Plan, error)
	Apply(ctx context.Context, p model.Plan) (int, error)
	SnapshotForce(ctx context.Context) (core.Snapshot, error)
}

const (
	staleText      = "changed since the plan was made"
	staleNotice    = "Something changed on the server — refreshed, please review again"
	restartWarning = "All connected clients will reconnect briefly (OpenVPN restart) so the revoked session ends immediately."
	disconnectNote = "This does not block the device: it can reconnect right away, and usually does. To lock it out, revoke it (d). The list can show the old connection for a few more seconds."
	takeoverNote   = "lazypivpn's rules sit at the top of FORWARD/DOCKER-USER; other hand-written restrictions placed before these lines will no longer apply to this client."
)

type dlgKind int

const (
	dlgConfirm  dlgKind = iota // revoke: y continues to the preview
	dlgPreview                 // Enter applies, Esc cancels
	dlgTakeover                // pick a candidate
	dlgResult                  // outcome, any key closes (d revokes if revoke is set)
	dlgStale                   // server changed: Enter makes a new plan
)

type dialog struct {
	kind    dlgKind
	title   string
	body    []string // confirm / result text
	plan    model.Plan
	rebuild func() (model.Plan, error) // fresh plan after a stale refusal
	intro   []string                   // extra lines above the changes in a preview
	scroll  int
	cands   []access.Candidate
	cur     int
	failed  bool
	revoke  string         // dlgResult: profile that d offers to revoke
	reopen  func()         // dlgStale: Enter re-enters the flow with a fresh plan
	stale   bool           // preview came from a stale refusal (intro starts with the notice)
	save    func() tea.Msg // settings preview: Enter runs this instead of applying a plan
}

type applyDoneMsg struct {
	plan    model.Plan
	rebuild func() (model.Plan, error)
	reopen  func()
	done    int
	err     error
	snap    core.Snapshot
	snapErr error
}

type spinMsg struct{}

var spinFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func spin() tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(time.Time) tea.Msg { return spinMsg{} })
}

// openPreview shows plan; intro lines are shown above the changes.
func (a *app) openPreview(p model.Plan, rebuild func() (model.Plan, error), intro ...string) {
	a.dlg = &dialog{kind: dlgPreview, title: p.Title, plan: p, rebuild: rebuild, intro: intro}
}

func (a *app) openResult(title string, failed bool, body ...string) {
	a.dlg = &dialog{kind: dlgResult, title: title, body: body, failed: failed}
}

// planThenPreview builds a plan and previews it; errors show as a notice.
func (a *app) planThenPreview(build func() (model.Plan, error), intro ...string) {
	p, err := build()
	if err != nil {
		a.openResult("Cannot make a plan", true, err.Error())
		return
	}
	a.openPreview(p, build, intro...)
}

func hasRestart(p model.Plan) bool {
	for _, c := range p.Changes {
		if c.Kind == "command" && len(c.Args) >= 2 && c.Args[0] == "systemctl" && c.Args[1] == "restart" {
			return true
		}
	}
	return false
}

func (a *app) startRevoke(name string) {
	build := func() (model.Plan, error) { return a.pl.PlanRevoke(name) }
	p, err := build()
	if err != nil {
		a.openResult("Cannot revoke "+name, true, err.Error())
		return
	}
	body := []string{fmt.Sprintf("Revoke %s? This cannot be undone: the certificate is revoked and the device can no longer connect.", name)}
	if hasRestart(p) {
		body = append(body, "", styWarn.Render(restartWarning))
	}
	a.dlg = &dialog{kind: dlgConfirm, title: "Revoke " + name, body: body, plan: p, rebuild: build,
		reopen: func() { a.startRevoke(name) }}
}

func (a *app) startDisconnect(name string) {
	build := func() (model.Plan, error) { return a.pl.PlanDisconnect(name) }
	p, err := build()
	var setup *core.ManagementSetupError
	if errors.As(err, &setup) {
		a.openResult("Cannot disconnect "+name+" yet", true, setup.Lines()...)
		return
	}
	if err != nil {
		a.openResult("Cannot disconnect "+name, true, err.Error())
		return
	}
	a.openPreview(p, build, styWarn.Render(disconnectNote), "")
}

func (a *app) startTakeover() {
	var c []access.Candidate
	for _, x := range a.snap.Takeover {
		if len(x.Lines) > 0 || len(x.Unconvertible) > 0 {
			c = append(c, x)
		}
	}
	if len(c) == 0 {
		return
	}
	d := &dialog{kind: dlgTakeover, title: "Take over hand-written rules", cands: c}
	for i, x := range c {
		if convertible(x) {
			d.cur = i
			break
		}
	}
	a.dlg = d
}

func convertible(c access.Candidate) bool { return len(c.Lines) > 0 && len(c.Unconvertible) == 0 }

// dialogKey handles keys while a dialog is open.
func (a *app) dialogKey(m tea.KeyMsg) (tea.Model, tea.Cmd) {
	d := a.dlg
	k := m.String()
	switch d.kind {
	case dlgConfirm:
		if k == "y" || k == "Y" {
			a.openPreview(d.plan, d.rebuild)
			a.dlg.reopen = d.reopen
		} else {
			a.dlg = nil // anything but y cancels
		}
	case dlgPreview:
		switch k {
		case "enter":
			if d.save != nil {
				return a, a.startSave(d)
			}
			return a, a.startApply(d)
		case "esc", "n", "q":
			a.dlg = nil
		case "j", "down":
			d.scroll++
		case "k", "up":
			d.scroll = max(0, d.scroll-1)
		case "pgdown":
			d.scroll += 10
		case "pgup":
			d.scroll = max(0, d.scroll-10)
		}
	case dlgTakeover:
		switch k {
		case "esc", "q":
			a.dlg = nil
		case "j", "down":
			d.cur = min(d.cur+1, len(d.cands)-1)
		case "k", "up":
			d.cur = max(0, d.cur-1)
		case "enter":
			c := d.cands[d.cur]
			if !convertible(c) {
				return a, nil
			}
			name := c.Name
			build := func() (model.Plan, error) {
				for _, f := range a.snap.Takeover {
					if f.Name == name && convertible(f) {
						return a.pl.PlanTakeover(f)
					}
				}
				return model.Plan{}, fmt.Errorf("%s no longer has hand-written rules to take over", name)
			}
			a.planThenPreview(build, styWarn.Render(takeoverNote), "")
		}
	case dlgResult:
		a.dlg = nil
		if k == "d" && d.revoke != "" {
			a.startRevoke(d.revoke) // asks for confirmation first
		}
	case dlgStale:
		a.dlg = nil
		if k == "enter" && d.reopen != nil {
			d.reopen() // opens a plan/confirm: never applies
		}
	}
	return a, nil
}

// startApply runs the plan off the UI goroutine. Only one apply at a time.
func (a *app) startApply(d *dialog) tea.Cmd {
	if a.applying {
		return nil
	}
	a.applying, a.applyTitle, a.spin = true, d.plan.Title, 0
	a.dlg = nil
	a.gen++ // refreshes started before the apply must not overwrite its result
	pl, plan, rebuild := a.pl, d.plan, d.rebuild
	reopen := d.reopen
	if reopen == nil {
		intro := d.intro
		if d.stale && len(intro) >= 2 {
			intro = intro[2:]
		}
		reopen = func() {
			a.planThenPreview(rebuild, append([]string{styWarn.Render(staleNotice), ""}, intro...)...)
			if a.dlg != nil && a.dlg.kind == dlgPreview {
				a.dlg.stale = true
			}
		}
	}
	wg := a.applyWG
	wg.Add(1)
	run := func() tea.Msg {
		defer wg.Done()
		// No deadline: killing pivpn or easy-rsa halfway would leave a
		// half-made profile. A hung command needs a kill from another shell.
		done, err := pl.Apply(context.Background(), plan)
		rctx, rcancel := context.WithTimeout(context.Background(), fetchTimeout)
		defer rcancel()
		s, serr := pl.SnapshotForce(rctx)
		return applyDoneMsg{plan: plan, rebuild: rebuild, reopen: reopen, done: done, err: err, snap: s, snapErr: serr}
	}
	return tea.Batch(run, spin())
}

// startSave runs a settings save off the UI goroutine.
func (a *app) startSave(d *dialog) tea.Cmd {
	if a.applying {
		return nil
	}
	a.applying, a.applyTitle, a.spin = true, "settings", 0
	a.dlg = nil
	a.gen++
	wg, save := a.applyWG, d.save
	wg.Add(1)
	return tea.Batch(func() tea.Msg { defer wg.Done(); return save() }, spin())
}

func (a *app) applyDone(m applyDoneMsg) {
	a.applying = false
	a.pendingForce = false
	a.gen++
	if m.snapErr == nil {
		a.takeSnapshot(m.snap)
	} else {
		a.err = m.snapErr
	}
	n := len(m.plan.Changes)
	switch {
	case m.err == nil:
		a.openResult("Done", false, styConnected.Render(fmt.Sprintf("✓ %s: applied %d change(s) and logged them.", m.plan.Title, m.done)))
	case m.done == 0 && strings.Contains(m.err.Error(), staleText):
		a.dlg = &dialog{kind: dlgStale, title: "Server changed", reopen: m.reopen, failed: true,
			body: []string{styWarn.Render(staleNotice), "", "Server changed — press Enter to review the new plan (nothing was applied)."}}
	case m.done >= n: // everything ran; only the change log failed
		a.openResult("Applied, with a warning", true, fmt.Sprintf("All %d change(s) were applied, but: %v", n, m.err))
	default:
		body := []string{fmt.Sprintf("Failed at step %d of %d: %s", m.done+1, n, m.plan.Changes[m.done].Summary), "", "Error: " + m.err.Error(), ""}
		if m.done > 0 {
			body = append(body, fmt.Sprintf("Steps 1..%d were applied and logged.", m.done))
		} else {
			body = append(body, "No earlier step was applied.")
		}
		body = append(body, "The view was refreshed from the server.")
		half := m.plan.AddsLimited
		if m.snapErr != nil || !a.isActive(half) {
			half = ""
		}
		if half != "" {
			body = append(body, "", styErr.Render(half+" exists, but its limits are not complete."),
				"Press d to revoke it, or any other key to keep it (e sets its limits again).")
		}
		a.openResult("Apply failed", true, body...)
		a.dlg.revoke = half
	}
}

func (a *app) isActive(name string) bool {
	for _, p := range a.snap.Profiles {
		if p.Name == name && !p.Revoked {
			return true
		}
	}
	return false
}

// ---------- rendering ----------

// clip shows h lines of lines starting at start.
func clip[T any](lines []T, start, h int) []T {
	if h <= 0 {
		return nil
	}
	if len(lines) <= h {
		return lines
	}
	start = max(0, min(start, len(lines)-h))
	return lines[start : start+h]
}

// modal draws body in a centered box; focus is the body line to keep visible.
func (a *app) modal(title string, body []string, focus int, hint string) string {
	return a.modalScroll(title, body, focus, hint, nil, nil)
}

// modalClick is modal whose body lines call click(index in body) when clicked.
func (a *app) modalClick(title string, body []string, focus int, hint string, click func(int)) string {
	return a.modalScroll(title, body, focus, hint, nil, click)
}

// modalScroll is modal with an explicit scroll offset (in wrapped lines)
// instead of following focus.
func (a *app) modalScroll(title string, body []string, focus int, hint string, scroll *int, click func(int)) string {
	w := min(a.w-2, 116)
	inner := w - 3
	var lines []string
	var from []int // body index of each line
	fl := 0
	for i, l := range body {
		if i == focus {
			fl = len(lines)
		}
		for _, wl := range strings.Split(ansi.Wrap(l, inner, ""), "\n") {
			lines = append(lines, " "+wl)
			from = append(from, i)
		}
	}
	maxBody := max(1, a.h-2-2-2)
	if len(lines) > maxBody {
		start := fl - maxBody/2
		if scroll != nil {
			*scroll = max(0, min(*scroll, len(lines)-maxBody))
			start = *scroll
		}
		lines, from = clip(lines, start, maxBody), clip(from, start, maxBody)
	} else if scroll != nil {
		*scroll = 0
	}
	lines = append(lines, "", " "+styDim.Render(truncate(hint, inner)))
	h := len(lines) + 2
	// where place puts the box: lipgloss gives the odd cell to the right/bottom
	x, y := max(0, a.w-w)/2, max(0, a.h-h)/2
	if click != nil {
		for i, n := range from {
			a.addZone(x+1, y+1+i, w-2, 1, func() { click(n) })
		}
	}
	a.hintZones(hint, x+2, y+h-2, inner)
	return place(a.w, a.h, box(title, lines, w, h, true))
}

const (
	rulesV4      = "/etc/iptables/rules.v4"
	blockBegin   = "# BEGIN lazypivpn"
	blockEnd     = "# END lazypivpn"
	maxCCDLines  = 40
	changeIndent = "     "
)

func isBackup(c model.Change) bool {
	return c.Kind == "write" && strings.HasPrefix(c.Summary, "Back up ")
}

// block returns the lazypivpn block of a rules.v4 text (markers included).
func block(s string) []string {
	var out []string
	in := false
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if t == blockBegin {
			in = true
		}
		if in {
			out = append(out, l)
		}
		if t == blockEnd {
			break
		}
	}
	return out
}

// lineDiff is a line diff (LCS): "  " unchanged, "- " removed, "+ " added.
func lineDiff(old, nw []string) []string {
	m, n := len(old), len(nw)
	lcs := make([][]int, m+1)
	for i := range lcs {
		lcs[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if old[i] == nw[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < m || j < n {
		switch {
		case i < m && j < n && old[i] == nw[j]:
			out = append(out, "  "+old[i])
			i++
			j++
		case j < n && (i == m || lcs[i][j+1] >= lcs[i+1][j]):
			out = append(out, "+ "+nw[j])
			j++
		default:
			out = append(out, "- "+old[i])
			i++
		}
	}
	return out
}

func colorDiff(l string) string {
	switch {
	case strings.HasPrefix(l, "+ "):
		return styConnected.Render(l)
	case strings.HasPrefix(l, "- "):
		return styErr.Render(l)
	}
	return styDim.Render(l)
}

// oldRulesV4 is the rules.v4 the plan was built from: the content of its backup change.
func oldRulesV4(p model.Plan) (string, bool) {
	for _, c := range p.Changes {
		if isBackup(c) && strings.HasSuffix(c.Summary, rulesV4) {
			return c.Content, true
		}
	}
	return "", false
}

func changeLines(p model.Plan) []string {
	var l []string
	for i, c := range p.Changes {
		l = append(l, fmt.Sprintf("%s %s", styBold.Render(fmt.Sprintf("%d.", i+1)), c.Summary))
		switch {
		case c.Kind == "command":
			l = append(l, changeIndent+styDim.Render("$ "+strings.Join(c.Args, " ")))
			if c.Password != "" {
				l = append(l, changeIndent+styDim.Render("the password goes to pivpn's own prompt and is not shown"))
			}
			if c.Content != "" && slices.Contains(c.Args, "--test") {
				// dry run of the complete file: a summary, the block diff is at the write step
				msg := fmt.Sprintf("validates the complete new %s (%d lines)", rulesV4, len(strings.Split(strings.TrimRight(c.Content, "\n"), "\n")))
				for j, w := range p.Changes {
					if w.Kind == "write" && w.Path == rulesV4 {
						msg += fmt.Sprintf("; the lazypivpn block change is shown at step %d", j+1)
						break
					}
				}
				l = append(l, changeIndent+styDim.Render(msg))
			} else if c.Content != "" { // stdin, e.g. the rules iptables-restore loads
				l = append(l, changeIndent+styDim.Render("rules loaded from stdin:"))
				for _, x := range strings.Split(strings.TrimRight(c.Content, "\n"), "\n") {
					l = append(l, changeIndent+styConnected.Render("| "+x))
				}
			}
		case isBackup(c):
			l = append(l, changeIndent+styDim.Render("backup → "+c.Path))
		case c.Kind == "write" && c.Path == rulesV4:
			l = append(l, changeIndent+styDim.Render("write "+c.Path+" (lazypivpn block):"))
			old, _ := oldRulesV4(p)
			for _, x := range lineDiff(block(old), block(c.Content)) {
				l = append(l, changeIndent+colorDiff(x))
			}
		case c.Kind == "write":
			l = append(l, changeIndent+styDim.Render("write "+c.Path))
			cl := strings.Split(strings.TrimRight(c.Content, "\n"), "\n")
			for j, x := range cl {
				if j == maxCCDLines {
					l = append(l, changeIndent+styDim.Render(fmt.Sprintf("… %d more lines", len(cl)-maxCCDLines)))
					break
				}
				l = append(l, changeIndent+styConnected.Render("+ "+x))
			}
		case c.Kind == "verify":
			what := "checks the easy-rsa index"
			if c.Path != "" {
				what += " and " + c.Path
			}
			l = append(l, changeIndent+styDim.Render(what+"; stops here if it is not revoked"))
		case c.Kind == "delete":
			l = append(l, changeIndent+styErr.Render("delete "+c.Path))
		}
	}
	return l
}

func (a *app) dialogView() string {
	d := a.dlg
	switch d.kind {
	case dlgConfirm:
		return a.modal(d.title, d.body, 0, "y continue to the preview · any other key cancels")
	case dlgResult:
		hint := "press any key"
		if d.revoke != "" {
			hint = "d revoke · " + hint
		}
		return a.modal(d.title, d.body, 0, hint)
	case dlgStale:
		return a.modal(d.title, d.body, 0, "Enter review the new plan · any other key cancels")
	case dlgPreview:
		body := append(append([]string{}, d.intro...), changeLines(d.plan)...)
		verb := "apply"
		if d.save != nil {
			verb = "save"
		}
		return a.modalScroll(d.title, body, 0, "enter "+verb+" · esc cancel · j/k pgup/pgdn scroll", &d.scroll, nil)
	}
	// takeover
	body := []string{styWarn.Render(takeoverNote), ""}
	focus := 0
	var first []int // body line where each candidate starts
	for i, c := range d.cands {
		first = append(first, len(body))
		mark := "  "
		if i == d.cur {
			mark, focus = styKey.Render("▸ "), len(body)
		}
		head := fmt.Sprintf("%s%s (%s)", mark, styBold.Render(c.Name), c.VPNIP)
		if !convertible(c) {
			body = append(body, head+" "+styDim.Render("— can't convert — left untouched"))
			body = append(body, "    "+styDim.Render("Can't convert, left untouched:"))
			for _, l := range c.Unconvertible {
				body = append(body, "      "+styDim.Render(fmt.Sprintf("[%s] %s", l.Table, l.Line)))
			}
			if len(c.Lines) > 0 {
				body = append(body, "    "+styDim.Render("(nothing is removed for this client)"))
			}
			body = append(body, "")
			continue
		}
		body = append(body, head, "    Remove these hand-written lines:")
		for _, l := range c.Lines {
			body = append(body, "      "+styErr.Render(fmt.Sprintf("[%s] %s", l.Table, l.Line)))
		}
		body = append(body, "    Result: limited to")
		for _, t := range c.Access.Targets {
			body = append(body, "      "+targetText(t))
		}
		body = append(body, "")
	}
	return a.modalClick(d.title, body, focus, "enter take over the selected client · j/k move · esc cancel", func(n int) {
		for i, f := range first {
			if n >= f {
				d.cur = i
			}
		}
	})
}
