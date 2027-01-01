package tui

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/access"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/core"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

const (
	defaultDays = 1080
	maxDays     = 3650 // same bound as core
)

// field is one single-line text input with an inline error.
type field struct {
	label, val, err string
	secret          bool // drawn as dots
}

type targetRow struct{ ip, proto, ports, label field }

func newTargetRow() targetRow {
	return targetRow{
		ip: field{label: "IP"}, proto: field{label: "Proto"},
		ports: field{label: "Ports"}, label: field{label: "Label"},
	}
}

func rowFor(t model.Target) targetRow {
	r := newTargetRow()
	r.ip.val, r.proto.val, r.label.val = t.IP.String(), t.Proto, t.Label
	ps := make([]string, len(t.Ports))
	for i, p := range t.Ports {
		ps[i] = strconv.Itoa(int(p))
	}
	r.ports.val = strings.Join(ps, ",")
	return r
}

type formKind int

const (
	formAdd formKind = iota
	formAddLimited
	formEdit
)

type form struct {
	kind     formKind
	profile  string // formEdit: profile being changed
	name     field
	days     field
	vpnIP    field
	password field // optional, add forms only
	repeat   field // the password again
	limited  bool  // formEdit: the full/limited toggle (always true for formAddLimited)
	targets  []targetRow
	targetsE string // error for the list as a whole
	cursor   int
	err      string // form-level error (e.g. a refused plan)

	profiles []model.Profile
	network  netip.Prefix
	lineSlot map[int]int  // body line -> slot, as last drawn (mouse)
	used     []netip.Addr // VPN IPs a new fixed IP must not take (core.Snapshot.UsedIPs)
}

// slot is one focusable element of the form.
type slot struct {
	f      *field
	toggle bool // full/limited toggle
	add    bool // "+ add target"
}

func (f *form) slots() []slot {
	var s []slot
	if f.kind != formEdit {
		s = append(s, slot{f: &f.name}, slot{f: &f.days})
	}
	if f.kind == formAddLimited {
		s = append(s, slot{f: &f.vpnIP})
	}
	if f.kind != formEdit {
		s = append(s, slot{f: &f.password}, slot{f: &f.repeat})
	}
	if f.kind == formEdit {
		s = append(s, slot{toggle: true})
	}
	if f.kind != formAdd && f.limited {
		for i := range f.targets {
			r := &f.targets[i]
			s = append(s, slot{f: &r.ip}, slot{f: &r.proto}, slot{f: &r.ports}, slot{f: &r.label})
		}
		s = append(s, slot{add: true})
	}
	return s
}

func (a *app) formBase(kind formKind) *form {
	return &form{kind: kind, name: field{label: "Name"}, days: field{label: "Days", val: strconv.Itoa(defaultDays)},
		vpnIP: field{label: "VPN IP"}, password: field{label: "Password", secret: true}, repeat: field{label: "Repeat", secret: true},
		profiles: a.snap.Profiles, network: a.snap.Server.Network, used: a.snap.UsedIPs}
}

func (a *app) openAddForm(limited bool) {
	if !a.loaded {
		a.notice = "still loading — try again in a moment"
		return
	}
	if !limited {
		a.form = a.formBase(formAdd)
		return
	}
	f := a.formBase(formAddLimited)
	f.limited = true
	f.targets = []targetRow{newTargetRow()}
	if ip, err := access.AllocIP(f.network, f.used, netip.Addr{}); err != nil {
		f.vpnIP.err = err.Error()
	} else {
		f.vpnIP.val = ip.String()
	}
	a.form = f
}

func (a *app) openEditForm(p model.Profile) {
	f := a.formBase(formEdit)
	f.profile = p.Name
	f.limited = p.Access.Limited
	for _, t := range p.Access.Targets {
		f.targets = append(f.targets, rowFor(t))
	}
	a.form = f
}

// key edits the form. It reports whether the user asked to submit or cancel.
func (f *form) key(m tea.KeyMsg) (submit, cancel bool) {
	sl := f.slots()
	f.cursor = max(0, min(f.cursor, len(sl)-1))
	cur := sl[f.cursor]
	switch k := m.String(); k {
	case "esc":
		return false, true
	case "tab", "down":
		f.cursor = (f.cursor + 1) % len(sl)
	case "shift+tab", "up":
		f.cursor = (f.cursor + len(sl) - 1) % len(sl)
	case "enter":
		if cur.add {
			f.addRow()
			return false, false
		}
		return true, false
	case "ctrl+d":
		f.deleteRow(cur)
	case " ", "left", "right":
		if cur.toggle {
			f.toggle()
			return false, false
		}
		if cur.add && k == " " {
			f.addRow()
			return false, false
		}
		if cur.f != nil && k == " " {
			f.typeInto(cur.f, " ")
		}
	case "backspace":
		if cur.f != nil && cur.f.val != "" {
			r := []rune(cur.f.val)
			cur.f.val, cur.f.err = string(r[:len(r)-1]), ""
		}
	case "ctrl+u":
		if cur.f != nil {
			cur.f.val, cur.f.err = "", ""
		}
	default:
		if m.Type == tea.KeyRunes && cur.f != nil {
			f.typeInto(cur.f, string(m.Runes))
		}
	}
	return false, false
}

func (f *form) typeInto(fl *field, s string) {
	fl.val += s
	fl.err, f.err, f.targetsE = "", "", ""
}

func (f *form) toggle() {
	f.limited = !f.limited
	if f.limited && len(f.targets) == 0 {
		f.targets = []targetRow{newTargetRow()}
	}
	f.err = ""
}

func (f *form) addRow() {
	f.targets = append(f.targets, newTargetRow())
	// focus the new row's IP field
	for i, s := range f.slots() {
		if s.f == &f.targets[len(f.targets)-1].ip {
			f.cursor = i
		}
	}
}

func (f *form) deleteRow(cur slot) {
	for i := range f.targets {
		r := &f.targets[i]
		if cur.f == &r.ip || cur.f == &r.proto || cur.f == &r.ports || cur.f == &r.label {
			f.targets = append(f.targets[:i], f.targets[i+1:]...)
			f.cursor = max(0, f.cursor-1)
			return
		}
	}
}

// parsePorts reads "80, 443" into ports.
func parsePorts(s string) ([]uint16, error) {
	var out []uint16
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("%q is not a port (1-65535)", p)
		}
		out = append(out, uint16(n))
	}
	return out, nil
}

// targetFieldFor picks the row field an access.ValidateTarget error belongs to.
func targetFieldFor(r *targetRow, err error) *field {
	m := err.Error()
	switch {
	case strings.Contains(m, "protocol"):
		return &r.proto
	case strings.Contains(m, "label"):
		return &r.label
	case strings.Contains(m, "port"):
		return &r.ports
	}
	return &r.ip
}

// validate checks every field. It returns a builder for the plan, or nil when
// there are errors (shown inline); no plan is built then.
func (f *form) validate(pl planner) func() (model.Plan, error) {
	ok := true
	bad := func(fl *field, msg string) { fl.err, ok = msg, false }
	f.err, f.targetsE = "", ""
	f.name.err, f.days.err, f.vpnIP.err, f.password.err, f.repeat.err = "", "", "", "", ""
	var days int
	if f.kind != formEdit {
		f.name.val = strings.TrimSpace(f.name.val)
		if err := core.ValidateName(f.name.val, f.profiles); err != nil {
			bad(&f.name, err.Error())
		}
		n, err := strconv.Atoi(strings.TrimSpace(f.days.val))
		if err != nil || n < 1 || n > maxDays {
			bad(&f.days, fmt.Sprintf("days must be a number from 1 to %d", maxDays))
		}
		days = n
		if err := core.ValidatePassword(f.password.val); err != nil {
			bad(&f.password, err.Error())
		} else if f.repeat.val != f.password.val {
			bad(&f.repeat, "the passwords are not the same")
		}
	}
	var vip netip.Addr
	if f.kind == formAddLimited {
		var want netip.Addr
		if s := strings.TrimSpace(f.vpnIP.val); s != "" {
			a, err := netip.ParseAddr(s)
			if err != nil {
				bad(&f.vpnIP, "not an IP address")
			}
			want = a
		}
		a, err := access.AllocIP(f.network, f.used, want)
		if err != nil {
			bad(&f.vpnIP, err.Error())
		}
		vip = a
	}
	var targets []model.Target
	if f.kind != formAdd && f.limited {
		if len(f.targets) == 0 {
			f.targetsE, ok = "add at least one target", false
		}
		for i := range f.targets {
			r := &f.targets[i]
			r.ip.err, r.proto.err, r.ports.err, r.label.err = "", "", "", ""
			ip, err := netip.ParseAddr(strings.TrimSpace(r.ip.val))
			if err != nil {
				bad(&r.ip, "not an IPv4 address")
				continue
			}
			ports, err := parsePorts(r.ports.val)
			if err != nil {
				bad(&r.ports, err.Error())
				continue
			}
			if len(ports) > 0 && strings.TrimSpace(r.proto.val) == "" {
				r.proto.val = "tcp"
			}
			t := model.Target{IP: ip, Proto: strings.ToLower(strings.TrimSpace(r.proto.val)), Ports: ports, Label: strings.TrimSpace(r.label.val)}
			if err := access.ValidateTarget(t); err != nil {
				bad(targetFieldFor(r, err), err.Error())
				continue
			}
			targets = append(targets, t)
		}
	}
	if !ok {
		return nil
	}
	name, password := f.name.val, f.password.val
	switch f.kind {
	case formAdd:
		return func() (model.Plan, error) { return pl.PlanAdd(name, days, password) }
	case formAddLimited:
		return func() (model.Plan, error) { return pl.PlanAddLimited(name, days, password, vip, targets) }
	}
	acc := model.Access{Limited: f.limited, Targets: targets}
	profile := f.profile
	return func() (model.Plan, error) { return pl.PlanEditAccess(profile, acc) }
}

func (f *form) title() string {
	switch f.kind {
	case formAdd:
		return "Add profile"
	case formAddLimited:
		return "Add limited profile"
	}
	return "Change access: " + f.profile
}

func input(fl field, focused bool) string {
	v := fl.val
	if fl.secret {
		v = strings.Repeat("•", utf8.RuneCountInString(v))
	}
	if focused {
		v += "▏"
	}
	s := "[" + v + "]"
	if focused {
		s = styKey.Render(s)
	}
	if fl.err != "" {
		s += " " + styErr.Render("← "+fl.err)
	}
	return s
}

// view renders the form body and the line of the focused element.
func (f *form) view() (lines []string, focus int) {
	sl := f.slots()
	f.cursor = max(0, min(f.cursor, len(sl)-1))
	focused := func(fl *field) bool { return sl[f.cursor].f == fl }
	f.lineSlot = map[int]int{}
	// mark records that the next line shows the slot is matches
	mark := func(is func(slot) bool) {
		if i := slices.IndexFunc(sl, is); i >= 0 {
			f.lineSlot[len(lines)] = i
		}
	}
	line := func(fl *field, lab string) {
		mark(func(s slot) bool { return s.f == fl })
		if focused(fl) {
			focus = len(lines)
		}
		lines = append(lines, styLabel.Render(fmt.Sprintf(" %-10s", lab))+input(*fl, focused(fl)))
	}
	if f.kind != formEdit {
		line(&f.name, "Name")
		line(&f.days, "Days")
	}
	if f.kind == formAddLimited {
		line(&f.vpnIP, "VPN IP")
	}
	if f.kind != formEdit {
		line(&f.password, "Password")
		if f.password.val == "" && f.password.err == "" {
			lines[len(lines)-1] += " " + styDim.Render("optional (empty = no password)")
		}
		line(&f.repeat, "Repeat")
	}
	if f.kind == formEdit {
		if sl[f.cursor].toggle {
			focus = len(lines)
		}
		mark(func(s slot) bool { return s.toggle })
		full, lim := "(•) full access  ( ) limited", "( ) full access  (•) limited"
		sel := full
		if f.limited {
			sel = lim
		}
		if sl[f.cursor].toggle {
			sel = styKey.Render(sel)
		}
		lines = append(lines, styLabel.Render(" Access    ")+sel)
	}
	if f.kind != formAdd && f.limited {
		lines = append(lines, "", styBold.Render(" Targets"))
		for i := range f.targets {
			r := &f.targets[i]
			rowFocused := focused(&r.ip) || focused(&r.proto) || focused(&r.ports) || focused(&r.label)
			head := styBold.Render(fmt.Sprintf(" Target %d", i+1))
			if rowFocused {
				head = styKey.Render(fmt.Sprintf(" ▸ Target %d", i+1))
			}
			lines = append(lines, "", head)
			for _, p := range []struct {
				fl   *field
				lab  string
				hint string
			}{
				{&r.ip, "IP", ""},
				{&r.proto, "Proto", "tcp/udp (empty = any; tcp if ports given)"},
				{&r.ports, "Ports", "e.g. 443,8443,22 (empty = all ports)"},
				{&r.label, "Label", ""},
			} {
				mark(func(s slot) bool { return s.f == p.fl })
				if focused(p.fl) {
					focus = len(lines)
				}
				l := "    " + styLabel.Render(fmt.Sprintf("%-6s", p.lab)) + " " + input(*p.fl, focused(p.fl))
				if p.hint != "" && p.fl.val == "" {
					l += " " + styDim.Render(p.hint)
				}
				lines = append(lines, l)
			}
		}
		lines = append(lines, "")
		mark(func(s slot) bool { return s.add })
		addLine := "  + add target"
		if sl[f.cursor].add {
			focus = len(lines)
			addLine = styKey.Render(addLine)
		}
		lines = append(lines, addLine)
		if f.targetsE != "" {
			lines = append(lines, styErr.Render(" ← "+f.targetsE))
		}
		lines = append(lines, "", styWarn.Render(" Everything else is blocked."))
	}
	if f.err != "" {
		lines = append(lines, "", styErr.Render(" "+f.err))
	}
	return lines, focus
}

func (f *form) hint() string {
	h := "enter review · tab/↓ next · shift+tab/↑ back · esc cancel"
	if f.kind != formAdd && f.limited {
		h = "enter review · tab next · ctrl+d delete target row · esc cancel"
	}
	if f.kind == formEdit {
		h += " · space toggles full/limited"
	}
	return h
}

// focusFirstError moves the cursor to the first field with an inline error.
func (f *form) focusFirstError() {
	for i, s := range f.slots() {
		if s.f != nil && s.f.err != "" {
			f.cursor = i
			return
		}
	}
}
