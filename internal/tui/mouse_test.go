package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/access"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/core"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

// find returns the screen cell where the nth (0-based) text starts.
func find(t *testing.T, a *app, text string, nth int) (x, y int) {
	t.Helper()
	v := ansi.Strip(a.View())
	for y, l := range strings.Split(v, "\n") {
		for off := 0; ; {
			i := strings.Index(l[off:], text)
			if i < 0 {
				break
			}
			if nth == 0 {
				return lipgloss.Width(l[:off+i]), y
			}
			nth--
			off += i + len(text)
		}
	}
	t.Fatalf("%q not on screen:\n%s", text, v)
	return 0, 0
}

func mouseAt(a *app, x, y int, b tea.MouseButton) tea.Cmd {
	_, cmd := a.Update(tea.MouseMsg{X: x, Y: y, Button: b, Action: tea.MouseActionPress})
	return cmd
}

// click clicks the nth text on screen, well after any earlier click.
func click(t *testing.T, a *app, text string, nth int) tea.Cmd {
	t.Helper()
	a.dlgOpened = time.Time{}
	x, y := find(t, a, text, nth)
	return mouseAt(a, x, y, tea.MouseButtonLeft)
}

func TestMouse_SelectsRowsAndPanels(t *testing.T) {
	a := fakeApp(&fakePlanner{})
	for i, p := range a.visibleProfiles() {
		a.focus = 1
		x, y := find(t, a, "[2] Profiles", 0)
		mouseAt(a, x, y+1+i, tea.MouseButtonLeft)
		if a.focus != 2 || a.selected().Name != p.Name {
			t.Errorf("row %d: focus %d, selected %v, want %s", i, a.focus, a.selected(), p.Name)
		}
	}
	click(t, a, "[3] Connected", 0)
	if a.focus != 3 {
		t.Errorf("focus = %d after clicking panel 3", a.focus)
	}
	click(t, a, "[1] Server", 0)
	if a.focus != 1 {
		t.Errorf("focus = %d after clicking panel 1", a.focus)
	}
}

func TestMouse_SelectsInScrolledList(t *testing.T) {
	s := fixtureSnap()
	s.Profiles = nil
	for i := range 60 {
		s.Profiles = append(s.Profiles, model.Profile{Name: fmt.Sprintf("host-%02d", i)})
	}
	a := newTestApp(s)
	a.focus, a.sel[1] = 2, 40
	click(t, a, "○ host-37", 0)
	if got := a.selected().Name; got != "host-37" {
		t.Errorf("selected %s", got)
	}
}

func TestMouse_WheelMovesSelection(t *testing.T) {
	a := fakeApp(&fakePlanner{})
	a.focus = 1
	x, y := find(t, a, "[2] Profiles", 0)
	mouseAt(a, x, y+1, tea.MouseButtonWheelDown)
	if a.focus != 2 || a.sel[1] != 1 {
		t.Errorf("focus %d sel %d", a.focus, a.sel[1])
	}
	a.View()
	mouseAt(a, x, y+1, tea.MouseButtonWheelUp)
	if a.sel[1] != 0 {
		t.Errorf("sel %d after wheel up", a.sel[1])
	}
}

func TestMouse_EveryBarHintIsUnderItsText(t *testing.T) {
	for _, w := range []int{60, 100, 120, 200} {
		a := fakeApp(&fakePlanner{})
		a.Update(tea.WindowSizeMsg{Width: w, Height: 35})
		lines := strings.Split(ansi.Strip(a.View()), "\n")
		bar := lines[len(lines)-1]
		n := 0
		for _, z := range a.zones {
			if z.y != a.h-1 {
				continue
			}
			n++
			text := ansi.Cut(bar, z.x, z.x+z.w)
			if _, ok := a.hintFor(strings.Fields(text)[0]); !ok || text != strings.TrimSpace(text) {
				t.Errorf("width %d: zone covers %q", w, text)
			}
		}
		if n < 3 {
			t.Errorf("width %d: %d hints clickable", w, n)
		}
	}
}

func TestMouse_BarThenDialogButtons(t *testing.T) {
	f := &fakePlanner{plan: samplePlan(), applyDone: 3}
	a := fakeApp(f)
	a.focus = 2
	click(t, a, "d revoke", 0)
	if a.dlg == nil || a.dlg.kind != dlgConfirm {
		t.Fatal("no confirmation")
	}
	click(t, a, "Revoke", 1) // the text itself is no button
	if a.dlg == nil || a.dlg.kind != dlgConfirm {
		t.Fatal("clicking the text did something")
	}
	click(t, a, "y continue", 0)
	if a.dlg == nil || a.dlg.kind != dlgPreview || f.applies != 0 {
		t.Fatal("no preview, or already applied")
	}
	drain(a, click(t, a, "enter apply", 0))
	if f.applies != 1 || a.dlg.kind != dlgResult {
		t.Fatalf("applies = %d", f.applies)
	}
	click(t, a, "press any key", 0)
	if a.dlg != nil {
		t.Error("result still open")
	}

	click(t, a, "d revoke", 0)
	click(t, a, "any other key cancels", 0)
	if a.dlg != nil || f.applies != 1 {
		t.Error("not cancelled")
	}
}

// A double-click must not press a button of the dialog the first click opened.
func TestMouse_DoubleClickIsNotAnApply(t *testing.T) {
	f := &fakePlanner{plan: samplePlan(), applyDone: 3}
	a := fakeApp(f)
	a.focus = 2
	click(t, a, "x remove", 0)
	x, y := find(t, a, "enter apply", 0)
	if cmd := mouseAt(a, x, y, tea.MouseButtonLeft); cmd != nil || a.applying {
		t.Fatal("applied within the guard time")
	}
	now := a.now()
	a.now = func() time.Time { return now.Add(clickGuard) }
	drain(a, mouseAt(a, x, y, tea.MouseButtonLeft))
	if f.applies != 1 {
		t.Fatal("click after the guard time ignored")
	}
	x, y = find(t, a, "press any key", 0)
	mouseAt(a, x, y, tea.MouseButtonLeft)
	if a.dlg == nil {
		t.Error("result closed by the same double-click")
	}
}

func TestMouse_IgnoredWhileApplying(t *testing.T) {
	f := &fakePlanner{plan: samplePlan()}
	a := fakeApp(f)
	x, y := find(t, a, "Q quit", 0)
	a.applying = true
	if cmd := mouseAt(a, x, y, tea.MouseButtonLeft); cmd != nil {
		t.Error("click did something during an apply")
	}
}

func TestMouse_PreviewWheelScrolls(t *testing.T) {
	p := samplePlan()
	for range 60 {
		p.Changes = append(p.Changes, p.Changes[2])
	}
	a := fakeApp(&fakePlanner{plan: p})
	a.openPreview(p, nil)
	a.View()
	mouseAt(a, 5, 5, tea.MouseButtonWheelDown)
	if a.dlg.scroll != 3 {
		t.Errorf("scroll = %d", a.dlg.scroll)
	}
}

func TestMouse_Form(t *testing.T) {
	a := fakeApp(&fakePlanner{plan: samplePlan()})
	a.openAddForm(true)
	click(t, a, "Ports", 0)
	send(a, "443")
	click(t, a, "Name", 0)
	send(a, "x")
	if a.form.targets[0].ports.val != "443" || a.form.name.val != "x" {
		t.Errorf("ports %q name %q", a.form.targets[0].ports.val, a.form.name.val)
	}
	click(t, a, "+ add target", 0)
	if len(a.form.targets) != 2 {
		t.Errorf("%d targets", len(a.form.targets))
	}
	click(t, a, "esc cancel", 0)
	if a.form != nil {
		t.Error("form still open")
	}

	a.openEditForm(model.Profile{Name: "p"})
	click(t, a, "full access", 0)
	if !a.form.limited {
		t.Error("toggle did not switch")
	}
}

func TestMouse_FormOnSmallScreen(t *testing.T) { // the body is clipped there
	a := fakeApp(&fakePlanner{})
	a.Update(tea.WindowSizeMsg{Width: 70, Height: 14})
	a.openAddForm(true)
	for range 6 {
		send(a, "tab")
	}
	click(t, a, "Proto", 0)
	send(a, "udp")
	if a.form.targets[0].proto.val != "udp" {
		t.Errorf("proto = %q", a.form.targets[0].proto.val)
	}
}

func TestMouse_Settings(t *testing.T) {
	a := fakeApp(&fakePlanner{})
	a.sett = &SettingsEnv{Path: "/x.env", Reload: func(config.Config) (*core.Service, ClientEnv, error) { return nil, ClientEnv{}, nil }}
	a.openSettings()
	click(t, a, "LAZYPIVPN_BACKUP_DIR", 0)
	if got := a.set.cur().key.Name; got != "LAZYPIVPN_BACKUP_DIR" {
		t.Errorf("cursor on %s", got)
	}
	click(t, a, "LAZYPIVPN_CHAIN", 0) // read-only
	if got := a.set.cur().key.Name; got != "LAZYPIVPN_BACKUP_DIR" {
		t.Errorf("cursor moved to read-only %s", got)
	}
}

func TestMouse_TakeoverSelectsCandidate(t *testing.T) {
	a := fakeApp(&fakePlanner{plan: samplePlan()})
	line := access.Candidate{Lines: make([]access.RuleLine, 1)}
	c1, c2 := line, line
	c1.Name, c2.Name = "cand-one", "cand-two"
	a.dlg = &dialog{kind: dlgTakeover, title: "Take over", cands: []access.Candidate{c1, c2}}
	click(t, a, "cand-two", 0)
	if a.dlg.cur != 1 {
		t.Errorf("cur = %d", a.dlg.cur)
	}
}

func TestMouse_ClickClosesHelp(t *testing.T) {
	a := fakeApp(&fakePlanner{})
	click(t, a, "? help", 0)
	if !a.help {
		t.Fatal("help not open")
	}
	a.View()
	mouseAt(a, 1, 1, tea.MouseButtonLeft)
	if a.help {
		t.Error("help still open")
	}
}
