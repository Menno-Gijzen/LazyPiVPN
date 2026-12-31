package tui

import (
	"context"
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

var t0 = time.Date(2026, 12, 30, 20, 0, 0, 0, time.UTC)

func fixtureSnap() core.Snapshot {
	return core.Snapshot{
		Server: model.ServerInfo{Running: true, Backend: "pivpn", Network: netip.MustParsePrefix("10.8.0.0/24"), Proto: "udp", Port: 1194, Dev: "tun"},
		Profiles: []model.Profile{
			{Name: "alice-phone", VPNIP: netip.MustParseAddr("10.8.0.2"), OvpnPath: "/home/pi/ovpns/alice-phone.ovpn",
				Expires: t0.AddDate(3, 0, 0), LastSeenKnown: true, LastSeen: t0,
				Session: &model.Session{Name: "alice-phone", RealAddr: "198.51.100.7:51172", Since: t0, BytesIn: 123456, BytesOut: 654321}},
			{Name: "bob-laptop", Revoked: true, RevokedAt: t0, OvpnPath: "/home/pi/ovpns/bob-laptop.ovpn"},
			{Name: "guest-tablet", VPNIP: netip.MustParseAddr("10.8.0.4"),
				Access: model.Access{Limited: true, Targets: []model.Target{{IP: netip.MustParseAddr("192.0.2.50"), Proto: "tcp", Ports: []uint16{443}, Label: "nas"}}}},
		},
		Log: []model.LogEvent{
			{Time: t0.Add(-time.Hour), Name: "alice-phone", Kind: "connect"},
			{Time: t0.Add(-30 * time.Minute), Name: "bob-laptop", Kind: "disconnect"},
		},
		OldestLog: time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC),
		Hooks:     access.Hooks{Forward: true, DockerUser: true, DockerUserExists: true, Input: true},
		UsedIPs:   []netip.Addr{netip.MustParseAddr("10.8.0.2"), netip.MustParseAddr("10.8.0.4"), netip.MustParseAddr("10.8.0.1")},
	}
}

func newTestApp(snap core.Snapshot) *app {
	a := newApp(func(context.Context) (core.Snapshot, error) { return snap, nil })
	a.now = func() time.Time { return t0.Add(2*time.Hour + 14*time.Minute) }
	var m tea.Model = a
	m, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 35})
	m, _ = m.Update(snapshotMsg{Snapshot: snap})
	return m.(*app)
}

func press(a *app, keys ...string) *app {
	var m tea.Model = a
	for _, k := range keys {
		var msg tea.KeyMsg
		switch k {
		case "tab":
			msg = tea.KeyMsg{Type: tea.KeyTab}
		case "down":
			msg = tea.KeyMsg{Type: tea.KeyDown}
		default:
			msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		}
		m, _ = m.Update(msg)
	}
	return m.(*app)
}

func mustContain(t *testing.T, view string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(view, w) {
			t.Errorf("view lacks %q\n%s", w, view)
		}
	}
}

func TestView_ShowsPanelsAndMarkers(t *testing.T) {
	v := press(newTestApp(fixtureSnap()), "v").View()
	mustContain(t, v, "[1] Server", "[2] Profiles (3)", "[3] Connected (1)",
		"● alice-phone", "✗ bob-laptop", "guest-tablet [limited]", "Log")
	if !strings.Contains(v, "○ guest-tablet") {
		t.Errorf("idle marker missing\n%s", v)
	}
	for i, l := range strings.Split(v, "\n") {
		if w := len([]rune(l)); w > 400 {
			t.Errorf("line %d suspiciously wide: %d", i, w)
		}
	}
}

func TestView_FitsWindow(t *testing.T) {
	v := newTestApp(fixtureSnap()).View()
	lines := strings.Split(v, "\n")
	if len(lines) != 35 {
		t.Errorf("want 35 lines, got %d", len(lines))
	}
}

func TestFocusKeys(t *testing.T) {
	a := newTestApp(fixtureSnap())
	if a.focus != 2 {
		t.Fatalf("default focus = %d", a.focus)
	}
	if a = press(a, "3"); a.focus != 3 {
		t.Errorf("3 -> %d", a.focus)
	}
	if a = press(a, "1"); a.focus != 1 {
		t.Errorf("1 -> %d", a.focus)
	}
	if a = press(a, "tab"); a.focus != 2 {
		t.Errorf("tab -> %d", a.focus)
	}
	if a = press(a, "tab", "tab"); a.focus != 1 {
		t.Errorf("tab wrap -> %d", a.focus)
	}
}

func TestMove(t *testing.T) {
	a := press(newTestApp(fixtureSnap()), "v", "2", "j", "j", "j")
	if a.sel[1] != 2 {
		t.Errorf("clamped sel = %d", a.sel[1])
	}
	a = press(a, "k")
	if a.sel[1] != 1 {
		t.Errorf("k: %d", a.sel[1])
	}
}

func TestKeys_HiddenWhenInvalid(t *testing.T) {
	a := press(newTestApp(fixtureSnap()), "v", "2", "j") // bob-laptop, revoked, has .ovpn
	v := a.View()
	if strings.Contains(v, "d revoke") {
		t.Errorf("d revoke shown on revoked profile\n%s", v)
	}
	mustContain(t, v, "x remove", "r refresh", "? help")
	// pressing d does nothing but also does not claim an action
	if b := press(a, "d"); b.notice != "" {
		t.Errorf("d on revoked acted: %q", b.notice)
	}

	a = press(a, "k") // alice-phone
	mustContain(t, a.View(), "d revoke", "e access", "c copy", "q qr", "x remove")
}

func TestKeys_NoRemoveWithoutOvpn(t *testing.T) {
	a := press(newTestApp(fixtureSnap()), "2", "j", "j") // guest-tablet: no ovpn
	v := a.View()
	if strings.Contains(v, "x remove") || strings.Contains(v, "q qr") || strings.Contains(v, "c copy") {
		t.Errorf("file keys shown without OvpnPath\n%s", v)
	}
	mustContain(t, v, "d revoke")
}

func TestKeys_ServerPanelOnlyGlobal(t *testing.T) {
	v := press(newTestApp(fixtureSnap()), "1").View()
	for _, k := range []string{"d revoke", "e access", "a add"} {
		if strings.Contains(v, k) {
			t.Errorf("%q on server panel", k)
		}
	}
	mustContain(t, v, "tab focus", "Q quit")
}

func TestKeys_AddOpensForm(t *testing.T) {
	a := send(fakeApp(&fakePlanner{}), "a")
	if a.form == nil {
		t.Fatal("a did not open the add form")
	}
	mustContain(t, a.View(), "Add profile", "Name", "Days", "1080")
}

func TestDetails_UnknownLastSeen(t *testing.T) {
	s := fixtureSnap()
	s.Profiles[0].LastSeenKnown = false
	s.Profiles[0].Session = nil
	v := press(newTestApp(s), "2").View()
	mustContain(t, v, "unknown (before 2026-07-01)")
}

func TestDetails_ConnectedAndLimited(t *testing.T) {
	v := press(newTestApp(fixtureSnap()), "2").View()
	mustContain(t, v, "198.51.100.7", "10.8.0.2")
	v = press(newTestApp(fixtureSnap()), "2", "j", "j").View()
	mustContain(t, v, "192.0.2.50", "443", "limited")
}

func TestBanner_HooksMissing(t *testing.T) {
	s := fixtureSnap()
	s.Hooks.Forward = false
	mustContain(t, newTestApp(s).View(), "firewall hooks missing — press F to repair")
	if strings.Contains(newTestApp(fixtureSnap()).View(), "press F") {
		t.Error("banner shown with all hooks present")
	}
}

func TestBanner_TakeoverAndWarnings(t *testing.T) {
	s := fixtureSnap()
	s.Takeover = []access.Candidate{{Name: "alice-phone", Lines: make([]access.RuleLine, 3)}}
	s.Warnings = []string{"something odd happened"}
	v := newTestApp(s).View()
	mustContain(t, v, "3 hand-written rules can be taken over — press T", "something odd happened")
}

func TestHelp(t *testing.T) {
	a := press(newTestApp(fixtureSnap()), "?")
	mustContain(t, a.View(), "Help", "revoke")
	a = press(a, "x") // any key closes, and is swallowed
	if strings.Contains(a.View(), "Help") {
		t.Error("help still open")
	}
}

func TestRefresh_DoesNotStack(t *testing.T) {
	calls := 0
	a := newApp(func(context.Context) (core.Snapshot, error) { calls++; return core.Snapshot{}, nil })
	var m tea.Model = a
	_, cmd := m.Update(tickMsg{})
	if cmd == nil || !a.inflight {
		t.Fatal("first tick should start a fetch")
	}
	_, cmd2 := m.Update(tickMsg{})
	_, cmd3 := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")})
	if cmd3 != nil {
		t.Error("r while in flight must not start another fetch now")
	}
	if !a.pendingForce {
		t.Error("r while in flight must queue one forced refresh")
	}
	if cmd2 == nil {
		t.Error("tick must keep ticking")
	}
	// the fetch itself runs once
	fetchMsgs := 0
	for _, c := range []tea.Cmd{cmd} {
		if sm, ok := runCmd(c).(snapshotMsg); ok {
			fetchMsgs++
			_ = sm
		}
	}
	if calls != 1 || fetchMsgs != 1 {
		t.Errorf("calls=%d fetchMsgs=%d", calls, fetchMsgs)
	}
	_, forcedCmd := m.Update(snapshotMsg{})
	if forcedCmd == nil || a.pendingForce {
		t.Error("the queued refresh must start when the current one ends")
	}
	m.Update(snapshotMsg{})
	if a.inflight {
		t.Error("snapshot must clear inflight")
	}
	if _, c := m.Update(tickMsg{}); c == nil || !a.inflight {
		t.Error("tick after completion should fetch again")
	}
}

// runCmd executes a batch/plain cmd and returns the snapshotMsg if any.
func runCmd(c tea.Cmd) tea.Msg {
	if c == nil {
		return nil
	}
	msg := c()
	if b, ok := msg.(tea.BatchMsg); ok {
		for _, cc := range b {
			if m := runCmd(cc); m != nil {
				if _, ok := m.(snapshotMsg); ok {
					return m
				}
			}
		}
		return nil
	}
	return msg
}

func TestSnapshotError_Shown(t *testing.T) {
	a := newTestApp(fixtureSnap())
	var m tea.Model = a
	m, _ = m.Update(snapshotMsg{err: context.DeadlineExceeded})
	v := m.(*app).View()
	mustContain(t, v, "refresh failed")
	mustContain(t, v, "alice-phone") // keeps last good data
}

func TestSelectionClampedAfterRefresh(t *testing.T) {
	a := press(newTestApp(fixtureSnap()), "2", "j", "j")
	s := fixtureSnap()
	s.Profiles = s.Profiles[:1]
	var m tea.Model = a
	m, _ = m.Update(snapshotMsg{Snapshot: s})
	if m.(*app).sel[1] != 0 {
		t.Errorf("sel = %d", m.(*app).sel[1])
	}
	_ = m.(*app).View()
}

func TestSmallWindowDoesNotPanic(t *testing.T) {
	var m tea.Model = newApp(func(context.Context) (core.Snapshot, error) { return core.Snapshot{}, nil })
	m, _ = m.Update(snapshotMsg{Snapshot: fixtureSnap()})
	for _, sz := range [][2]int{{0, 0}, {10, 3}, {40, 10}, {80, 24}} {
		m, _ = m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		_ = m.View()
	}
}

// End to end against the committed fixture tree.
func TestFixtureTree_Renders(t *testing.T) {
	src := "../../testdata/root"
	dst := t.TempDir()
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
	fsys := sys.FS{Root: dst}
	cfg := config.Config{Chain: "LAZYPIVPN", Backend: "pivpn", Unit: "openvpn@server",
		BackupDir: "/var/backups/lazypivpn", ChangeLog: "/var/log/lazypivpn.log"}
	b, err := detect.Detect(cfg, fsys)
	if err != nil {
		t.Fatal(err)
	}
	svc := core.New(cfg, b, fsys, &sys.FixtureRunner{Dir: dst}, func() time.Time { return t0 })
	snap, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	v := press(newTestApp(snap), "v").View()
	mustContain(t, v, "[2] Profiles (3)", "alice-phone", "bob-laptop", "guest-tablet")
	if os.Getenv("TUI_DUMP") != "" {
		t.Log("\n" + v)
	}
}

func TestBanner_NoLimitedClients_NoHooksBanner(t *testing.T) {
	s := fixtureSnap()
	s.Profiles[2].Access = model.Access{}
	s.Hooks = access.Hooks{}
	if v := newTestApp(s).View(); strings.Contains(v, "press F") {
		t.Errorf("banner without limited clients\n%s", v)
	}
}

func TestBanner_HookCheckError_IsWarningNotBanner(t *testing.T) {
	s := fixtureSnap()
	s.Hooks = access.Hooks{}
	s.Warnings = []string{"cannot check the firewall hooks: exec: iptables not found"}
	v := newTestApp(s).View()
	mustContain(t, v, "cannot check the firewall hooks")
	if strings.Contains(v, "press F") {
		t.Errorf("F banner on hook-check error\n%s", v)
	}
}

func TestBanner_CoreHooksWarningNotDuplicated(t *testing.T) {
	s := fixtureSnap()
	s.Hooks.Forward = false
	s.Warnings = []string{"firewall hooks missing (FORWARD): limits may not be enforced, re-apply the firewall"}
	v := newTestApp(s).View()
	mustContain(t, v, "press F to repair")
	if strings.Contains(v, "re-apply the firewall") {
		t.Error("core warning duplicated")
	}
}

func TestSelectionFollowsProfileAcrossRefresh(t *testing.T) {
	a := press(newTestApp(fixtureSnap()), "2", "j", "j") // guest-tablet
	s := fixtureSnap()
	// a new profile sorts in front, bob disappears
	s.Profiles = []model.Profile{{Name: "aaa-new"}, s.Profiles[0], s.Profiles[2]}
	var m tea.Model = a
	m, _ = m.Update(snapshotMsg{Snapshot: s})
	if p := m.(*app).selected(); p == nil || p.Name != "guest-tablet" {
		t.Fatalf("selected = %+v", p)
	}
	// selected profile vanished: clamp
	s.Profiles = s.Profiles[:1]
	m, _ = m.Update(snapshotMsg{Snapshot: s})
	if p := m.(*app).selected(); p == nil || p.Name != "aaa-new" {
		t.Fatalf("after removal selected = %+v", p)
	}
	// connected panel follows too
	b := press(newTestApp(fixtureSnap()), "3")
	s2 := fixtureSnap()
	other := model.Profile{Name: "aaa-conn", Session: &model.Session{Name: "aaa-conn", Since: t0}}
	s2.Profiles = append([]model.Profile{other}, s2.Profiles...)
	m = b
	m, _ = m.Update(snapshotMsg{Snapshot: s2})
	if p := m.(*app).selected(); p == nil || p.Name != "alice-phone" {
		t.Fatalf("connected selected = %+v", p)
	}
}

func TestBar_KeepsHelpAndQuitAt80Cols(t *testing.T) {
	var m tea.Model = newTestApp(fixtureSnap())
	m, _ = m.Update(tea.WindowSizeMsg{Width: 80, Height: 30})
	lines := strings.Split(m.View(), "\n")
	bar := lines[len(lines)-1]
	mustContain(t, bar, "? help", "Q quit")
}

func TestConnectedShowsDuration(t *testing.T) {
	mustContain(t, newTestApp(fixtureSnap()).View(), "2h14m")
}

func TestRefresh_QueuedForceRunsOnceAfterCurrent(t *testing.T) {
	normal, forced := 0, 0
	a := newApp(func(context.Context) (core.Snapshot, error) { normal++; return core.Snapshot{}, nil })
	a.force = func(context.Context) (core.Snapshot, error) { forced++; return core.Snapshot{}, nil }
	var m tea.Model = a
	_, cmd := m.Update(tickMsg{})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")}) // still only one queued
	msg := runCmd(cmd)
	_, next := m.Update(msg)
	if next == nil {
		t.Fatal("queued force did not start when the refresh completed")
	}
	_, after := m.Update(runCmd(next))
	if after != nil {
		t.Error("a second forced refresh was started")
	}
	if normal != 1 || forced != 1 {
		t.Errorf("normal=%d forced=%d", normal, forced)
	}
}

func TestBanner_CRLUnreadable_OffersRepair(t *testing.T) {
	s := fixtureSnap()
	w := "OpenVPN cannot read its CRL (/etc/openvpn/crl.pem) — every client will be refused; press F to repair"
	s.Warnings = []string{w}
	a := newTestApp(s)
	v := a.View()
	mustContain(t, v, "OpenVPN cannot read its CRL", "press F to repair")
	if strings.Count(v, "OpenVPN cannot read its CRL") != 1 {
		t.Error("CRL banner duplicated")
	}
	f := &fakePlanner{plan: model.Plan{Title: "Repair OpenVPN CRL"}}
	a.pl = f
	press(a, "F")
	if len(f.plans) != 1 || f.plans[0] != "repair" {
		t.Errorf("F did not plan a repair: %v", f.plans)
	}
}
