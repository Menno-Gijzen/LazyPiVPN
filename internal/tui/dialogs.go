package tui

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"lazypivpn/internal/access"
	"lazypivpn/internal/core"
	"lazypivpn/internal/model"
)

// planner is what the UI needs from core.Service (a fake in tests).
type planner interface {
	PlanAdd(name string, days int) (model.Plan, error)
	PlanAddLimited(name string, days int, ip netip.Addr, targets []model.Target) (model.Plan, error)
	PlanEditAccess(name string, a model.Access) (model.Plan, error)
	PlanRevoke(name string) (model.Plan, error)
	PlanRemoveOvpn(name string) (model.Plan, error)
	PlanRepairHooks() (model.Plan, error)
	PlanTakeover(c access.Candidate) (model.Plan, error)
	Apply(ctx context.Context, p model.Plan) (int, error)
	SnapshotForce(ctx context.Context) (core.Snapshot, error)
}

const (
	staleText      = "changed since the plan was made"
	staleNotice    = "Something changed on the server — refreshed, please review again"
	restartWarning = "All connected clients will reconnect briefly (OpenVPN restart) so the revoked session ends immediately."
	takeoverNote   = "lazypivpn's rules sit at the top of FORWARD/DOCKER-USER; other hand-written restrictions placed before these lines will no longer apply to this client."
	applyTimeout   = 5 * time.Minute
	maxWriteLines  = 12
)

type dlgKind int

const (
	dlgConfirm  dlgKind = iota // revoke: y continues to the preview
	dlgPreview                 // Enter applies, Esc cancels
	dlgTakeover                // pick a candidate
	dlgResult                  // outcome, any key closes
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
}

type applyDoneMsg struct {
	plan    model.Plan
	rebuild func() (model.Plan, error)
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
	a.dlg = &dialog{kind: dlgConfirm, title: "Revoke " + name, body: body, plan: p, rebuild: build}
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
		} else {
			a.dlg = nil // anything but y cancels
		}
	case dlgPreview:
		switch k {
		case "enter":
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
	run := func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
		defer cancel()
		done, err := pl.Apply(ctx, plan)
		rctx, rcancel := context.WithTimeout(context.Background(), fetchTimeout)
		defer rcancel()
		s, serr := pl.SnapshotForce(rctx)
		return applyDoneMsg{plan: plan, rebuild: rebuild, done: done, err: err, snap: s, snapErr: serr}
	}
	return tea.Batch(run, spin())
}

func (a *app) applyDone(m applyDoneMsg) {
	a.applying = false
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
		if m.rebuild != nil {
			if p, err := m.rebuild(); err == nil {
				a.openPreview(p, m.rebuild, styWarn.Render(staleNotice), "")
				return
			} else {
				a.openResult("Review again", true, staleNotice, "", "The plan can no longer be made: "+err.Error())
				return
			}
		}
		a.openResult("Review again", true, staleNotice)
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
		a.openResult("Apply failed", true, body...)
	}
}

// ---------- rendering ----------

// clip shows h lines of lines starting at start.
func clip(lines []string, start, h int) []string {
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
	return a.modalScroll(title, body, focus, hint, nil)
}

// modalScroll is modal with an explicit scroll offset (in wrapped lines)
// instead of following focus.
func (a *app) modalScroll(title string, body []string, focus int, hint string, scroll *int) string {
	w := min(a.w-2, 116)
	inner := w - 3
	var lines []string
	fl := 0
	for i, l := range body {
		if i == focus {
			fl = len(lines)
		}
		for _, wl := range strings.Split(ansi.Wrap(l, inner, ""), "\n") {
			lines = append(lines, " "+wl)
		}
	}
	maxBody := max(1, a.h-2-2-2)
	if len(lines) > maxBody {
		start := fl - maxBody/2
		if scroll != nil {
			*scroll = max(0, min(*scroll, len(lines)-maxBody))
			start = *scroll
		}
		lines = clip(lines, start, maxBody)
	} else if scroll != nil {
		*scroll = 0
	}
	lines = append(lines, "", " "+styDim.Render(truncate(hint, inner)))
	return place(a.w, a.h, box(title, lines, w, len(lines)+2, true))
}

func changeLines(p model.Plan) []string {
	var l []string
	for i, c := range p.Changes {
		l = append(l, fmt.Sprintf("%s %s", styBold.Render(fmt.Sprintf("%d.", i+1)), c.Summary))
		switch c.Kind {
		case "command":
			l = append(l, "     "+styDim.Render("$ "+strings.Join(c.Args, " ")))
		case "write":
			l = append(l, "     "+styDim.Render("write "+c.Path))
			cl := strings.Split(strings.TrimRight(c.Content, "\n"), "\n")
			for j, x := range cl {
				if j == maxWriteLines {
					l = append(l, "     "+styDim.Render(fmt.Sprintf("… %d more lines", len(cl)-maxWriteLines)))
					break
				}
				l = append(l, "     "+styConnected.Render("+ "+x))
			}
		case "delete":
			l = append(l, "     "+styErr.Render("delete "+c.Path))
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
		return a.modal(d.title, d.body, 0, "press any key")
	case dlgPreview:
		body := append(append([]string{}, d.intro...), changeLines(d.plan)...)
		return a.modalScroll(d.title, body, 0, "enter apply · esc cancel · j/k scroll", &d.scroll)
	}
	// takeover
	body := []string{styWarn.Render(takeoverNote), ""}
	focus := 0
	for i, c := range d.cands {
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
	return a.modal(d.title, body, focus, "enter take over the selected client · j/k move · esc cancel")
}
