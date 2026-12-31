package tui

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/backend/detect"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/core"
)

const settingsPath = "/etc/lazypivpn/.env"

var settingsKeys = []string{
	"LAZYPIVPN_SSH_TARGET", "LAZYPIVPN_BACKEND", "LAZYPIVPN_CHAIN", "LAZYPIVPN_BACKUP_DIR",
	"LAZYPIVPN_CHANGE_LOG", "LAZYPIVPN_SETUPVARS", "LAZYPIVPN_SERVER_CONF", "LAZYPIVPN_CCD_DIR",
	"LAZYPIVPN_PKI_DIR", "LAZYPIVPN_STATUS_FILE", "LAZYPIVPN_OVPN_DIR", "LAZYPIVPN_UNIT",
}

// settingsEnv is a service on the fixture tree whose env file lives in the
// same temp root; Reload builds a fresh service from the reloaded config.
func newSettingsEnv(t *testing.T, fileBody string, reloadErr error) *svcEnv {
	t.Helper()
	for _, k := range settingsKeys {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	e := newSvcEnv(t, nil)
	if err := e.fsys.WriteFile(settingsPath, []byte(fileBody), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, info, err := config.LoadInfo(e.fsys.Root + settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	mkEnv := func(c config.Config) ClientEnv {
		return ClientEnv{SSHTarget: c.SSHTarget, InstallUser: "pi", ReadFile: e.fsys.ReadFile}
	}
	e.app.env = mkEnv(cfg)
	e.app.sett = &SettingsEnv{FS: e.fsys, Cfg: cfg, Info: info, Path: settingsPath,
		Reload: func(c config.Config) (*core.Service, ClientEnv, error) {
			if reloadErr != nil {
				return nil, ClientEnv{}, reloadErr
			}
			b, err := detect.Detect(c, e.fsys)
			if err != nil {
				return nil, ClientEnv{}, err
			}
			return core.New(c, b, e.fsys, e.fake, func() time.Time { return testNow }), mkEnv(c), nil
		}}
	return e
}

func key(a *app, k tea.KeyType) *app {
	m, _ := a.Update(tea.KeyMsg{Type: k})
	return m.(*app)
}

// editRow focuses the settings row of name and replaces its value.
func editRow(t *testing.T, a *app, name, val string) *app {
	t.Helper()
	for i := 0; i <= len(settingsKeys); i++ {
		if a.set.rows[a.set.cursor].key.Name == name {
			a = key(a, tea.KeyCtrlU)
			return typeText(a, val)
		}
		a = send(a, "tab")
	}
	t.Fatalf("row %s not focusable", name)
	return a
}

func fileText(t *testing.T, e *svcEnv) string {
	t.Helper()
	b, err := e.fsys.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const settingsSeed = "# lazypivpn settings\nLAZYPIVPN_SSH_TARGET=pi@192.0.2.10\nLAZYPIVPN_UNIT=openvpn@server\n"

func TestSettings_ReadOnlyChainAndEnvOverride(t *testing.T) {
	e := newSettingsEnv(t, settingsSeed, nil)
	t.Setenv("LAZYPIVPN_UNIT", "openvpn@envunit")
	cfg, info, _ := config.LoadInfo(e.fsys.Root + settingsPath)
	e.app.sett.Cfg, e.app.sett.Info = cfg, info
	a := send(e.app, "s")
	if a.set == nil {
		t.Fatal("s did not open settings")
	}
	v := a.View()
	mustContain(t, v, "LAZYPIVPN_CHAIN")
	mustContain(t, v, "changing it would orphan the live firewall chains")
	mustContain(t, v, "set by the environment; a file change would have no effect")
	mustContain(t, v, "openvpn@envunit")
	mustContain(t, v, "file")
	// the cursor never lands on a read-only row
	for i := 0; i < 2*len(settingsKeys); i++ {
		n := a.set.rows[a.set.cursor].key.Name
		if n == "LAZYPIVPN_CHAIN" || n == "LAZYPIVPN_UNIT" {
			t.Fatalf("cursor on read-only row %s", n)
		}
		a = send(a, "tab")
	}
	// typing on it is impossible: only editable rows change
	a = typeText(a, "zzz")
	for _, r := range a.set.rows {
		if (r.key.Name == "LAZYPIVPN_CHAIN" || r.key.Name == "LAZYPIVPN_UNIT") && strings.Contains(r.f.val, "zzz") {
			t.Errorf("read-only row %s edited", r.key.Name)
		}
	}
}

func TestSettings_InlineValidation(t *testing.T) {
	e := newSettingsEnv(t, settingsSeed, nil)
	a := send(e.app, "s")
	a = editRow(t, a, "LAZYPIVPN_CCD_DIR", "relative/dir")
	a = editRow(t, a, "LAZYPIVPN_SSH_TARGET", "nohost")
	a = send(a, "enter")
	if a.dlg != nil || a.set == nil {
		t.Fatal("invalid values must keep the settings screen open without a preview")
	}
	v := a.View()
	mustContain(t, v, "must be an absolute path")
	mustContain(t, v, "must look like user@host")
	if got := fileText(t, e); got != settingsSeed {
		t.Errorf("file written despite errors: %q", got)
	}
}

func TestSettings_UnsafeValueIsAnInlineError(t *testing.T) {
	e := newSettingsEnv(t, settingsSeed, nil)
	a := send(e.app, "s")
	a = editRow(t, a, "LAZYPIVPN_CCD_DIR", "/srv/my dir")
	a = send(a, "enter")
	if a.dlg != nil {
		t.Fatal("unsafe value reached the preview")
	}
	mustContain(t, a.View(), "cannot be written safely")
}

func TestSettings_NoChangesNoPreview(t *testing.T) {
	e := newSettingsEnv(t, settingsSeed, nil)
	a := send(send(e.app, "s"), "enter")
	if a.dlg != nil {
		t.Fatal("preview without changes")
	}
	mustContain(t, a.View(), "no changes")
}

func TestSettings_SaveRequiresConfirm(t *testing.T) {
	e := newSettingsEnv(t, settingsSeed, nil)
	a := send(e.app, "s")
	a = editRow(t, a, "LAZYPIVPN_SSH_TARGET", "pi@192.0.2.77")
	a = send(a, "enter")
	if a.dlg == nil || a.dlg.kind != dlgPreview {
		t.Fatal("expected a preview")
	}
	v := a.View()
	mustContain(t, v, "- LAZYPIVPN_SSH_TARGET=pi@192.0.2.10")
	mustContain(t, v, "+ LAZYPIVPN_SSH_TARGET=pi@192.0.2.77")
	mustContain(t, v, "# lazypivpn settings")
	if strings.Index(v, "- LAZYPIVPN_SSH_TARGET") > strings.Index(v, "+ LAZYPIVPN_SSH_TARGET") {
		t.Error("removals must come before additions")
	}
	if got := fileText(t, e); got != settingsSeed {
		t.Fatalf("written before Enter: %q", got)
	}
	// anything but Enter cancels without writing and returns to the form
	a = send(a, "esc")
	if a.dlg != nil || a.set == nil || fileText(t, e) != settingsSeed {
		t.Fatal("esc must cancel and keep the form")
	}
	a = send(a, "enter")
	_, cmd := a.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drain(a, cmd)
	want := strings.Replace(settingsSeed, "192.0.2.10", "192.0.2.77", 1)
	if got := fileText(t, e); got != want {
		t.Fatalf("file = %q want %q", got, want)
	}
	fi, _ := os.Stat(e.fsys.Root + settingsPath)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", fi.Mode().Perm())
	}
	lb, err := e.fsys.ReadFile("/var/log/lazypivpn.log")
	if err != nil {
		t.Fatal(err)
	}
	log := string(lb)
	mustContain(t, log, "settings: LAZYPIVPN_SSH_TARGET pi@192.0.2.10 → pi@192.0.2.77")
}

func TestSettings_ReloadRebuildsService(t *testing.T) {
	e := newSettingsEnv(t, settingsSeed, nil)
	old := e.app.pl
	a := send(e.app, "s")
	a = editRow(t, a, "LAZYPIVPN_SSH_TARGET", "pi@192.0.2.77")
	a = send(a, "enter")
	_, cmd := a.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drain(a, cmd)
	if a.pl == old {
		t.Fatal("service was not replaced")
	}
	if a.set != nil || a.dlg == nil || a.dlg.failed {
		t.Fatalf("expected the success result; set=%v dlg=%+v", a.set != nil, a.dlg)
	}
	mustContain(t, a.View(), "Saved 1 setting")
	a = send(a, "x") // close result
	a.focus = 2
	for i, p := range a.snap.Profiles {
		if !p.Revoked && p.OvpnPath != "" {
			a.sel[1] = i
			break
		}
	}
	a = send(a, "c")
	mustContain(t, a.View(), "scp pi@192.0.2.77:")
	if a.snap.Server.Backend == "" {
		t.Error("snapshot not refreshed after reload")
	}
}

func TestSettings_ReloadFailureKeepsOldService(t *testing.T) {
	e := newSettingsEnv(t, settingsSeed, errors.New("kaput"))
	old := e.app.pl
	a := send(e.app, "s")
	a = editRow(t, a, "LAZYPIVPN_SSH_TARGET", "pi@192.0.2.77")
	a = send(a, "enter")
	_, cmd := a.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drain(a, cmd)
	if a.pl != old {
		t.Fatal("old service must stay")
	}
	if !strings.Contains(fileText(t, e), "192.0.2.77") {
		t.Fatal("file should have been written")
	}
	v := a.View()
	mustContain(t, v, "kaput")
	mustContain(t, v, "already written")
	mustContain(t, v, settingsPath)
}

func TestSettings_WriteFailureShowsErrorAndKeepsForm(t *testing.T) {
	e := newSettingsEnv(t, settingsSeed, nil)
	a := send(e.app, "s")
	a = editRow(t, a, "LAZYPIVPN_SSH_TARGET", "pi@192.0.2.77")
	a = send(a, "enter")
	// the file stays readable but its directory is read-only: the write itself fails
	dir := e.fsys.Root + "/etc/lazypivpn"
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if f, err := os.CreateTemp(dir, "probe"); err == nil {
		f.Close()
		t.Skip("directory permissions are not enforced (running as root?)")
	}
	_, cmd := a.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drain(a, cmd)
	if a.dlg == nil || !a.dlg.failed {
		t.Fatalf("expected a failure dialog, got %+v", a.dlg)
	}
	mustContain(t, a.View(), "Nothing was changed")
	if got := fileText(t, e); got != settingsSeed {
		t.Errorf("file changed: %q", got)
	}
	if a.pl != e.svc {
		t.Error("service replaced after failed write")
	}
	a = send(a, "x")
	if a.set == nil {
		t.Error("form should stay open after a failed write")
	}
}

func TestSettings_SaveAbortsWhenFileChangedSincePreview(t *testing.T) {
	e := newSettingsEnv(t, settingsSeed, nil)
	a := send(e.app, "s")
	a = editRow(t, a, "LAZYPIVPN_SSH_TARGET", "pi@192.0.2.77")
	a = send(a, "enter")
	edited := settingsSeed + "# hand edit\n"
	if err := e.fsys.WriteFile(settingsPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cmd := a.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drain(a, cmd)
	mustContain(t, a.View(), "env file changed since the preview — review again")
	if got := fileText(t, e); got != edited {
		t.Errorf("file overwritten: %q", got)
	}
	if a.pl != e.svc {
		t.Error("service replaced")
	}
}

func TestSettings_ReadOnlyRowNeverBecomesUpdate(t *testing.T) {
	e := newSettingsEnv(t, settingsSeed, nil)
	a := send(e.app, "s")
	for i := range a.set.rows {
		if a.set.rows[i].key.Name == "LAZYPIVPN_CHAIN" {
			a.set.rows[i].f.val = "OTHER"
		}
	}
	if ups, ok := a.set.validate(); !ok || len(ups) != 0 {
		t.Fatalf("ups=%v ok=%v", ups, ok)
	}
}
