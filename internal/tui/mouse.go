package tui

import (
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// clickGuard is how long clicks are ignored after a click opened a dialog, so
// a double-click can never press a button of the dialog it just opened.
const clickGuard = 500 * time.Millisecond

// zone is a clickable part of the last drawn frame. View rebuilds the list;
// Bubble Tea calls View and Update on the same goroutine.
type zone struct {
	x, y, w, h int
	click      func() (tea.Model, tea.Cmd)
	wheel      func(d int) // nil = does not scroll
}

func (z zone) has(x, y int) bool { return x >= z.x && x < z.x+z.w && y >= z.y && y < z.y+z.h }

func (a *app) addZone(x, y, w, h int, click func()) {
	a.zones = append(a.zones, zone{x: x, y: y, w: w, h: h, click: func() (tea.Model, tea.Cmd) {
		click()
		return a, nil
	}})
}

// addKeyZone makes a part of the screen act as key k.
func (a *app) addKeyZone(x, y, w int, k string) {
	a.zones = append(a.zones, zone{x: x, y: y, w: w, h: 1, click: func() (tea.Model, tea.Cmd) { return a.key(keyMsg(k)) }})
}

// keyMsg is the message Bubble Tea sends for key k.
func keyMsg(k string) tea.KeyMsg {
	switch k {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "shift+tab":
		return tea.KeyMsg{Type: tea.KeyShiftTab}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "ctrl+d":
		return tea.KeyMsg{Type: tea.KeyCtrlD}
	case "ctrl+u":
		return tea.KeyMsg{Type: tea.KeyCtrlU}
	case "space":
		return tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
}

func (a *app) mouse(m tea.MouseMsg) (tea.Model, tea.Cmd) {
	if a.applying || m.Action != tea.MouseActionPress {
		return a, nil
	}
	switch m.Button {
	case tea.MouseButtonWheelUp:
		a.wheel(m, -1)
	case tea.MouseButtonWheelDown:
		a.wheel(m, 1)
	case tea.MouseButtonLeft:
		if since := a.now().Sub(a.dlgOpened); since >= 0 && since < clickGuard {
			return a, nil
		}
		if a.help || a.qr != nil { // any key closes these, so does any click
			return a.key(keyMsg("esc"))
		}
		for i := len(a.zones) - 1; i >= 0; i-- { // the last one drawn is on top
			if z := a.zones[i]; z.click != nil && z.has(m.X, m.Y) {
				before := a.dlg
				model, cmd := z.click()
				if a.dlg != nil && a.dlg != before {
					a.dlgOpened = a.now()
				}
				return model, cmd
			}
		}
	}
	return a, nil
}

func (a *app) wheel(m tea.MouseMsg, d int) {
	key := "down"
	if d < 0 {
		key = "up"
	}
	switch {
	case a.help || a.qr != nil:
	case a.dlg != nil:
		switch a.dlg.kind {
		case dlgPreview:
			a.dlg.scroll = max(0, a.dlg.scroll+3*d)
		case dlgTakeover:
			a.dialogKey(keyMsg(key))
		}
	case a.set != nil:
		a.set.key(keyMsg(key))
	case a.form != nil:
		a.form.key(keyMsg(key))
	default:
		for i := len(a.zones) - 1; i >= 0; i-- {
			if z := a.zones[i]; z.wheel != nil && z.has(m.X, m.Y) {
				z.wheel(d)
				return
			}
		}
	}
}

// panelZones makes a left-hand panel at row y clickable, and its list rows
// (n of them, drawn by listPanel) selectable.
func (a *app) panelZones(panel, n, y, w, h int) {
	a.addZone(0, y, w, h, func() { a.focus = panel })
	if n == 0 {
		return
	}
	a.zones[len(a.zones)-1].wheel = func(d int) {
		a.focus = panel
		a.move(d)
	}
	rows := max(h-2, 0)
	start := window(n, a.sel[panel-1], rows)
	for i := start; i < n && i-start < rows; i++ {
		a.addZone(1, y+1+i-start, w-2, 1, func() { a.focus, a.sel[panel-1] = panel, i })
	}
}

// hintZones makes the parts of a dialog's hint line ("enter apply · esc
// cancel") act as the keys they name.
func (a *app) hintZones(hint string, x, y, w int) {
	const sep = " · "
	pos := 0
	for _, part := range strings.Split(hint, sep) {
		pw := lipgloss.Width(part)
		if k := hintKey(part); k != "" && pos < w {
			a.addKeyZone(x+pos, y, min(pw, w-pos), k)
		}
		pos += pw + lipgloss.Width(sep)
	}
}

// hintKey is the key a part of a hint line stands for ("" = none).
func hintKey(part string) string {
	switch part {
	case "press any key", "any other key cancels":
		return "esc"
	}
	first, _, _ := strings.Cut(strings.ToLower(part), " ")
	first, _, _ = strings.Cut(first, "/") // "tab/↓ next"
	switch first {
	case "enter", "esc", "tab", "shift+tab", "ctrl+d", "ctrl+u", "space", "y", "d":
		return first
	}
	return ""
}

// clickLine puts the cursor on the form element drawn at body line n; the
// toggle and "+ add target" also act.
func (f *form) clickLine(n int) {
	i, ok := f.lineSlot[n]
	if !ok {
		return
	}
	sl := f.slots()
	if i >= len(sl) {
		return
	}
	f.cursor = i
	switch {
	case sl[i].toggle:
		f.toggle()
	case sl[i].add:
		f.addRow()
	}
}

// clickLine selects the editable setting drawn at body line n.
func (s *settings) clickLine(n int) {
	if i, ok := s.lineRow[n]; ok && s.rows[i].ro == "" {
		s.cursor, s.err = i, ""
	}
}
