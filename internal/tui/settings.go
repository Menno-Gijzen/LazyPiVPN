package tui

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/core"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

const envOverrideReason = "set by the environment; a file change would have no effect"

// SettingsEnv is what the settings screen (key s) needs.
type SettingsEnv struct {
	FS   sys.FS
	Cfg  config.Config // the configuration the running service uses
	Info config.Info   // where its values came from
	Path string        // env file to write, as a path under FS.Root
	// Reload builds the service and client environment for a reloaded config.
	Reload func(config.Config) (*core.Service, ClientEnv, error)
}

// WithSettings enables the settings screen.
func WithSettings(s SettingsEnv) Option { return func(a *app) { a.sett = &s } }

type settingsRow struct {
	key    config.Key
	f      field
	orig   string
	source string
	ro     string // non-empty: shown, not editable
}

type settings struct {
	rows   []settingsRow
	cursor int
	err    string
	// lineRow maps body lines to rows, as last drawn (mouse).
	lineRow map[int]int
}

func (a *app) openSettings() {
	if a.sett == nil || a.sett.Reload == nil {
		a.notice = "settings are not available in this mode"
		return
	}
	s := &settings{}
	for _, k := range config.Keys {
		r := settingsRow{key: k, source: a.sett.Info.Source(k.Name), ro: k.ReadOnlyReason}
		if r.source == "environment" && r.ro == "" {
			r.ro = envOverrideReason
		}
		r.orig = a.sett.Cfg.Value(k.Name)
		r.f = field{label: k.Name, val: r.orig}
		s.rows = append(s.rows, r)
	}
	s.cursor = s.firstEditable()
	a.set = s
}

func (s *settings) firstEditable() int {
	for i, r := range s.rows {
		if r.ro == "" {
			return i
		}
	}
	return 0
}

func (s *settings) move(d int) {
	n := len(s.rows)
	for i := 1; i <= n; i++ {
		j := ((s.cursor+d*i)%n + n) % n
		if s.rows[j].ro == "" {
			s.cursor = j
			return
		}
	}
}

func (s *settings) cur() *settingsRow { return &s.rows[s.cursor] }

// key edits the form; it reports submit / cancel.
func (s *settings) key(m tea.KeyMsg) (submit, cancel bool) {
	r := s.cur()
	editable := r.ro == ""
	switch k := m.String(); k {
	case "esc":
		return false, true
	case "tab", "down":
		s.move(1)
	case "shift+tab", "up":
		s.move(-1)
	case "enter":
		return true, false
	case "backspace":
		if editable && r.f.val != "" {
			rs := []rune(r.f.val)
			r.f.val, r.f.err = string(rs[:len(rs)-1]), ""
		}
	case "ctrl+u":
		if editable {
			r.f.val, r.f.err = "", ""
		}
	case " ":
		if editable {
			r.f.val, r.f.err = r.f.val+" ", ""
		}
	default:
		if editable && m.Type == tea.KeyRunes {
			r.f.val, r.f.err = r.f.val+string(m.Runes), ""
		}
	}
	s.err = ""
	return false, false
}

func isPathKey(name string) bool {
	switch name {
	case "LAZYPIVPN_SSH_TARGET", "LAZYPIVPN_BACKEND", "LAZYPIVPN_CHAIN", "LAZYPIVPN_UNIT":
		return false
	}
	return true
}

// validate checks the changed rows (errors inline) and returns the updates.
func (s *settings) validate() ([]config.Update, bool) {
	var ups []config.Update
	ok := true
	for i := range s.rows {
		r := &s.rows[i]
		r.f.err = ""
		if r.ro != "" {
			continue
		}
		v := strings.TrimSpace(r.f.val)
		if isPathKey(r.key.Name) && v != "" && filepath.IsAbs(v) {
			v = filepath.Clean(v)
		}
		r.f.val = v
		if v == r.orig {
			continue
		}
		err := config.ValidateValue(r.key.Name, v)
		if err == nil {
			_, err = config.RenderEnv(nil, []config.Update{{Key: r.key.Name, Value: v}})
		}
		if err != nil {
			r.f.err, ok = trimKey(err.Error(), r.key.Name), false
			continue
		}
		ups = append(ups, config.Update{Key: r.key.Name, Value: v})
	}
	return ups, ok
}

// trimKey drops the leading "KEY: " / "KEY " the config errors carry; the row already names the key.
func trimKey(msg, key string) string {
	msg = strings.TrimPrefix(msg, key+": ")
	return strings.TrimPrefix(msg, key+" ")
}

func (s *settings) view(path string) (lines []string, focus int) {
	lines = append(lines, styDim.Render(" env file: "+path), "")
	s.lineRow = map[int]int{}
	for i := range s.rows {
		r := &s.rows[i]
		foc := i == s.cursor
		s.lineRow[len(lines)] = i
		if foc {
			focus = len(lines)
		}
		mark := "  "
		if foc {
			mark = styKey.Render("▸ ")
		}
		label := styLabel.Render(fmt.Sprintf("%-22s", r.key.Name))
		src := styDim.Render(r.source)
		if r.ro != "" {
			lines = append(lines, mark+label+" "+r.f.val+"  "+src+styDim.Render(" · read-only"))
			lines = append(lines, "    "+styDim.Render(r.ro))
			continue
		}
		lines = append(lines, mark+label+" "+input(r.f, foc)+"  "+src)
		if foc && r.f.val == "" {
			def := "auto-detected"
			if r.key.Default != "" {
				def = "default " + r.key.Default
			}
			lines = append(lines, "    "+styDim.Render("empty = "+def))
		}
	}
	if s.err != "" {
		lines = append(lines, "", styErr.Render(" "+s.err))
	}
	return lines, focus
}

// submitSettings validates and opens the preview of the env file change.
func (a *app) submitSettings() {
	s := a.set
	ups, ok := s.validate()
	if !ok {
		for i, r := range s.rows {
			if r.f.err != "" {
				s.cursor = i
				break
			}
		}
		return
	}
	if len(ups) == 0 {
		s.err = "no changes to save"
		return
	}
	path := a.sett.Path
	old, err := a.sett.FS.ReadFile(path)
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		s.err = "cannot read " + path + ": " + err.Error()
		return
	}
	nw, err := config.RenderEnv(old, ups)
	if err != nil {
		s.err = err.Error()
		return
	}
	intro := []string{"Env file: " + path}
	if missing {
		intro = append(intro, styWarn.Render("The file does not exist yet: it will be created (mode 0600)."))
	}
	intro = append(intro, styDim.Render("The new values are used immediately; no restart is needed."), "")
	split := func(b []byte) []string {
		if len(b) == 0 {
			return nil
		}
		return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	}
	for _, l := range removalsFirst(lineDiff(split(old), split(nw))) {
		intro = append(intro, colorDiff(l))
	}
	olds := map[string]string{}
	for _, r := range s.rows {
		olds[r.key.Name] = r.orig
	}
	save := a.saveSettings(ups, olds, old)
	a.dlg = &dialog{kind: dlgPreview, title: "Save settings", intro: intro, save: save}
}

// removalsFirst orders each run of changed lines as "- " lines, then "+ " lines.
func removalsFirst(d []string) []string {
	var out, add []string
	flush := func() { out, add = append(out, add...), nil }
	for _, l := range d {
		if strings.HasPrefix(l, "+ ") {
			add = append(add, l)
			continue
		}
		if !strings.HasPrefix(l, "- ") {
			flush()
		}
		out = append(out, l)
	}
	flush()
	return out
}

// settingsDoneMsg is the outcome of a save, handled on the UI goroutine.
type settingsDoneMsg struct {
	ups       []config.Update
	olds      map[string]string
	path      string
	wrote     bool
	err       error // write / verify failed
	cfg       config.Config
	info      config.Info
	svc       *core.Service
	env       ClientEnv
	reloadErr error
	snap      core.Snapshot
	snapErr   error
	logErr    error
}

type noteLogger interface{ LogNote(string) error }

func shown(v string) string {
	if v == "" {
		return "(empty)"
	}
	return v
}

// saveSettings returns the job run after Enter on the preview: write, reload,
// rebuild the service, refresh. It runs off the UI goroutine and touches no app state.
func (a *app) saveSettings(ups []config.Update, olds map[string]string, previewed []byte) func() tea.Msg {
	env, oldPl := *a.sett, a.pl
	return func() tea.Msg {
		m := settingsDoneMsg{ups: ups, olds: olds, path: env.Path}
		cfg, info, err := config.WriteEnvChecked(env.FS, env.Path, ups, previewed)
		if err != nil {
			m.err = err
			return m
		}
		m.wrote, m.cfg, m.info = true, cfg, info
		svc, cenv, rerr := env.Reload(cfg)
		var logger noteLogger
		switch {
		case rerr != nil:
			m.reloadErr = rerr
			logger, _ = oldPl.(noteLogger)
		case svc == nil:
			m.reloadErr = errors.New("no service returned")
		default:
			m.svc, m.env, logger = svc, cenv, svc
		}
		if logger != nil {
			for _, u := range ups {
				if e := logger.LogNote(fmt.Sprintf("settings: %s %s → %s", u.Key, shown(olds[u.Key]), shown(u.Value))); e != nil {
					m.logErr = e
				}
			}
		}
		if m.svc != nil {
			ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
			defer cancel()
			m.snap, m.snapErr = m.svc.SnapshotForce(ctx)
		}
		return m
	}
}

func (a *app) settingsDone(m settingsDoneMsg) {
	a.applying = false
	a.pendingForce = false
	a.gen++
	if m.err != nil {
		a.openResult("Settings not saved", true, "Nothing was changed: "+m.err.Error())
		return
	}
	a.sett.Cfg, a.sett.Info = m.cfg, m.info // the file is the truth, even if the reload failed
	a.set = nil
	if m.reloadErr != nil {
		a.openResult("Saved, but not reloaded", true,
			fmt.Sprintf("The settings were already written to %s,", m.path),
			"but the service could not be rebuilt from them:", "  "+m.reloadErr.Error(), "",
			"The old configuration stays active. Fix the value (press s) or the file, then restart lazypivpn.")
		return
	}
	a.pl = m.svc
	a.fetch, a.force = m.svc.Snapshot, m.svc.SnapshotForce
	a.env = m.env
	body := []string{styConnected.Render(fmt.Sprintf("✓ Saved %d setting(s) to %s and reloaded.", len(m.ups), m.path)), ""}
	for _, u := range m.ups {
		body = append(body, fmt.Sprintf("  %s  %s → %s", u.Key, shown(m.olds[u.Key]), shown(u.Value)))
	}
	failed := false
	if m.snapErr != nil {
		a.err, failed = m.snapErr, true
		body = append(body, "", styWarn.Render("The view could not be refreshed: "+m.snapErr.Error()))
	} else {
		a.takeSnapshot(m.snap)
	}
	if m.logErr != nil {
		failed = true
		body = append(body, "", styWarn.Render("Could not write the change log: "+m.logErr.Error()))
	}
	a.openResult("Settings saved", failed, body...)
}
