package tui

import "github.com/Menno-Gijzen/LazyPiVPN/internal/model"

// hint is one entry of the bottom bar.
type hint struct{ key, label string }

func (h hint) text() string { return h.key + " " + h.label }

var helpHints = []hint{
	{"tab", "focus"}, {"1/2/3", "focus panel"}, {"j/k", "move"},
	{"a", "add"}, {"l", "add limited"}, {"e", "access"}, {"d", "revoke"}, {"D", "disconnect"},
	{"c", "copy scp"}, {"q", "qr"}, {"x", "remove .ovpn"}, {"o", "restore .ovpn"},
	{"v", "show/hide revoked"}, {"F", "repair firewall"}, {"T", "take over rules"},
	{"s", "settings"}, {"r", "refresh"}, {"?", "help"}, {"Q", "quit"},
}

// hints returns the keys valid for the focused panel and its selection.
func (a *app) hints() []hint {
	h := []hint{{"tab", "focus"}}
	if a.focus == 2 {
		h = append(h, hint{"a", "add"}, hint{"l", "add limited"})
	}
	if p := a.selected(); p != nil {
		if !p.Revoked {
			h = append(h, hint{"e", "access"}, hint{"d", "revoke"})
			if p.OvpnPath != "" {
				h = append(h, hint{"c", "copy scp"}, hint{"q", "qr"})
			} else if !p.Expired(a.now()) {
				h = append(h, hint{"o", "restore .ovpn"})
			}
		}
		if p.OvpnPath != "" {
			h = append(h, hint{"x", "remove .ovpn"})
		}
	}
	if a.revokedCount() > 0 {
		label := "show revoked"
		if a.showRevoked {
			label = "hide revoked"
		}
		h = append(h, hint{"v", label})
	}
	if p := a.selected(); p != nil && p.Session != nil { // late: a narrow bar drops the last hints
		h = append(h, hint{"D", "disconnect"})
	}
	return append(h, hint{"s", "settings"}, hint{"r", "refresh"}, hint{"?", "help"}, hint{"Q", "quit"})
}

func (a *app) hintFor(key string) (hint, bool) {
	for _, h := range a.hints() {
		if h.key == key {
			return h, true
		}
	}
	return hint{}, false
}

// connected lists profiles with a live session.
func connected(ps []model.Profile) []model.Profile {
	var out []model.Profile
	for _, p := range ps {
		if p.Session != nil && !p.Revoked {
			out = append(out, p)
		}
	}
	return out
}
