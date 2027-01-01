package tui

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/access"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/backend/detect"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/core"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

// fakePlanner records calls; its plans and results are canned.
type fakePlanner struct {
	plan       model.Plan
	planErr    error
	applyDone  int
	applyErr   error
	applyErrs  []error // consumed per Apply call when set (applyDone = 0)
	applies    int
	plans      []string
	snapForces int
	snap       core.Snapshot
	lastArgs   []any
}

func (f *fakePlanner) rec(name string, args ...any) (model.Plan, error) {
	f.plans = append(f.plans, name)
	f.lastArgs = args
	return f.plan, f.planErr
}
func (f *fakePlanner) PlanAdd(n string, d int, pw string) (model.Plan, error) {
	return f.rec("add", n, d, pw)
}
func (f *fakePlanner) PlanAddLimited(n string, d int, pw string, ip netip.Addr, ts []model.Target) (model.Plan, error) {
	return f.rec("addLimited", n, d, ip, ts, pw)
}
func (f *fakePlanner) PlanEditAccess(n string, a model.Access) (model.Plan, error) {
	return f.rec("edit", n, a)
}
func (f *fakePlanner) PlanRevoke(n string) (model.Plan, error)      { return f.rec("revoke", n) }
func (f *fakePlanner) PlanRemoveOvpn(n string) (model.Plan, error)  { return f.rec("removeOvpn", n) }
func (f *fakePlanner) PlanRestoreOvpn(n string) (model.Plan, error) { return f.rec("restoreOvpn", n) }
func (f *fakePlanner) PlanDisconnect(n string) (model.Plan, error)  { return f.rec("disconnect", n) }
func (f *fakePlanner) PlanRepairHooks() (model.Plan, error)         { return f.rec("repair") }
func (f *fakePlanner) PlanTakeover(c access.Candidate) (model.Plan, error) {
	return f.rec("takeover", c.Name)
}
func (f *fakePlanner) Apply(_ context.Context, p model.Plan) (int, error) {
	f.applies++
	if len(f.applyErrs) > 0 {
		e := f.applyErrs[0]
		f.applyErrs = f.applyErrs[1:]
		return 0, e
	}
	return f.applyDone, f.applyErr
}
func (f *fakePlanner) SnapshotForce(context.Context) (core.Snapshot, error) {
	f.snapForces++
	return f.snap, nil
}

func samplePlan() model.Plan {
	return model.Plan{Title: "Add profile carol-pad", Changes: []model.Change{
		{Kind: "command", Args: []string{"pivpn", "add", "-n", "carol-pad", "nopass", "-d", "1080"}, Summary: "Create profile carol-pad with pivpn"},
		{Kind: "write", Path: "/etc/openvpn/ccd/carol-pad", Content: "ifconfig-push 10.8.0.9 255.255.255.0\n", Summary: "Write the ccd file"},
		{Kind: "delete", Path: "/tmp/x.ovpn", Summary: "Delete /tmp/x.ovpn"},
	}}
}

func fakeApp(f *fakePlanner) *app {
	a := newTestApp(fixtureSnap())
	a.pl = f
	f.snap = fixtureSnap()
	a.force = func(ctx context.Context) (core.Snapshot, error) { return f.SnapshotForce(ctx) }
	return a
}

// send feeds raw messages; text is typed as runes, named keys by name.
func send(a *app, keys ...string) *app {
	var m tea.Model = a
	for _, k := range keys {
		var msg tea.KeyMsg
		switch k {
		case "tab":
			msg = tea.KeyMsg{Type: tea.KeyTab}
		case "enter":
			msg = tea.KeyMsg{Type: tea.KeyEnter}
		case "esc":
			msg = tea.KeyMsg{Type: tea.KeyEsc}
		case "down":
			msg = tea.KeyMsg{Type: tea.KeyDown}
		case "up":
			msg = tea.KeyMsg{Type: tea.KeyUp}
		case "backspace":
			msg = tea.KeyMsg{Type: tea.KeyBackspace}
		case "ctrl+d":
			msg = tea.KeyMsg{Type: tea.KeyCtrlD}
		case "space":
			msg = tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
		default:
			msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		}
		m, _ = m.Update(msg)
	}
	return m.(*app)
}

// sendCmd is send for one key that returns the resulting command.
func sendCmd(a *app, key string) tea.Cmd {
	msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)}
	if key == "enter" {
		msg = tea.KeyMsg{Type: tea.KeyEnter}
	}
	_, cmd := a.Update(msg)
	return cmd
}

// drain runs cmd (and batched commands) synchronously and feeds the results
// to the app.
func drain(a *app, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch m := cmd().(type) {
	case tea.BatchMsg:
		for _, c := range m {
			drain(a, c)
		}
	case nil:
	default:
		_, c := a.Update(m)
		if _, spun := m.(spinMsg); !spun {
			drain(a, c)
		}
	}
}

// ---- real service on the fixture tree ----

var testNow = time.Date(2026, 12, 30, 20, 30, 0, 0, time.UTC)

func copyTree(t *testing.T) string {
	t.Helper()
	dst := t.TempDir()
	src := "../../testdata/root"
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

type svcEnv struct {
	svc  *core.Service
	fake *sys.FakeRunner
	fsys sys.FS
	app  *app
}

func ok() sys.FakeResp     { return sys.FakeResp{} }
func absent() sys.FakeResp { return sys.FakeResp{Err: &sys.ExitError{Code: 1}} }

func newSvcEnv(t *testing.T, mutate func(fsys sys.FS, resp map[string]sys.FakeResp)) *svcEnv {
	t.Helper()
	root := copyTree(t)
	fsys := sys.FS{Root: root}
	journal, _ := os.ReadFile("../../testdata/journal.txt")
	resp := map[string]sys.FakeResp{
		"systemctl is-active openvpn@server": {Out: []byte("active\n")},
		"ip -4 -o addr show": {Out: []byte("2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n" +
			"3: tun0    inet 10.8.0.1/24 scope global tun0\n")},
		"journalctl -u openvpn@server -o short-iso --no-pager --since -180d": {Out: journal},
	}
	for _, k := range []string{"-S", "-S LAZYPIVPN", "-S LAZYPIVPN-IN", "-S DOCKER-USER",
		"-C FORWARD -i tun0 -j LAZYPIVPN", "-C DOCKER-USER -i tun0 -j LAZYPIVPN", "-C INPUT -i tun0 -j LAZYPIVPN-IN"} {
		resp["iptables -w "+k] = ok()
	}
	if mutate != nil {
		mutate(fsys, resp)
	}
	cfg := config.Config{Chain: "LAZYPIVPN", BackupDir: "/var/backups/lazypivpn", ChangeLog: "/var/log/lazypivpn.log",
		Backend: "pivpn", Unit: "openvpn@server"}
	b, err := detect.Detect(cfg, fsys)
	if err != nil {
		t.Fatal(err)
	}
	fake := &sys.FakeRunner{Responses: resp}
	svc := core.New(cfg, b, fsys, fake, func() time.Time { return testNow })
	s, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a := New(svc).(*app)
	a.now = func() time.Time { return testNow }
	var m tea.Model = a
	m, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m, _ = m.Update(snapshotMsg{Snapshot: s})
	return &svcEnv{svc: svc, fake: fake, fsys: fsys, app: m.(*app)}
}

func (e *svcEnv) selectProfile(name string) {
	for i, p := range e.app.snap.Profiles {
		if p.Name == name {
			e.app.focus, e.app.sel[1] = 2, i
			return
		}
	}
	panic("no profile " + name)
}

func (e *svcEnv) allowCommands(p model.Plan) {
	for _, c := range p.Changes {
		if c.Kind == "command" {
			e.fake.Responses[strings.Join(c.Args, " ")] = ok()
		}
	}
}

var errBoom = errors.New("boom")
