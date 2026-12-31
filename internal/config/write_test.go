package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

func TestWriteEnv_PreservesCommentsAndOrder(t *testing.T) {
	old := "# my notes\nLAZYPIVPN_UNIT=openvpn@server\n\n# ssh\nLAZYPIVPN_SSH_TARGET=pi@192.0.2.10\nOTHER_TOOL=keep me\nLAZYPIVPN_CHAIN=LAZYPIVPN\n"
	got, err := RenderEnv([]byte(old), []Update{{"LAZYPIVPN_SSH_TARGET", "pi@192.0.2.77"}})
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(old, "192.0.2.10", "192.0.2.77", 1)
	if string(got) != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestWriteEnv_AppendsNewKey(t *testing.T) {
	got, err := RenderEnv([]byte("# c\nLAZYPIVPN_UNIT=openvpn@server"), []Update{{"LAZYPIVPN_BACKEND", "pivpn"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "# c\nLAZYPIVPN_UNIT=openvpn@server\nLAZYPIVPN_BACKEND=pivpn\n"; string(got) != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestWriteEnv_EmptyValueKeepsKey(t *testing.T) {
	got, err := RenderEnv([]byte("LAZYPIVPN_SSH_TARGET=pi@192.0.2.10\n"), []Update{{"LAZYPIVPN_SSH_TARGET", ""}})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "LAZYPIVPN_SSH_TARGET=\n" {
		t.Fatalf("got %q", got)
	}
}

func TestWriteEnv_RejectsUnsafeValue(t *testing.T) {
	for _, v := range []string{"a b", "a\nB=c", "a=b", `a"b`, "a'b", "$HOME", "`id`", "a\tb", "a#b", "a\\b"} {
		if _, err := RenderEnv(nil, []Update{{"LAZYPIVPN_SSH_TARGET", v}}); err == nil {
			t.Errorf("value %q accepted", v)
		}
	}
	if _, err := RenderEnv(nil, []Update{{"NOT_A_KEY", "x"}}); err == nil {
		t.Error("unknown key accepted")
	}
}

func TestWriteEnv_AtomicAndPerms(t *testing.T) {
	clearEnv(t)
	fsys := sys.FS{Root: t.TempDir()}
	const p = "/cfg/.env"
	if err := fsys.WriteFile(p, []byte("# hi\nLAZYPIVPN_SSH_TARGET=pi@192.0.2.10\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, info, err := WriteEnv(fsys, p, []Update{{"LAZYPIVPN_SSH_TARGET", "pi@192.0.2.77"}})
	if err != nil {
		t.Fatal(err)
	}
	if c.SSHTarget != "pi@192.0.2.77" || info.File != fsys.Root+p {
		t.Fatalf("cfg %+v info %+v", c, info)
	}
	fi, err := os.Stat(fsys.Root + p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(filepath.Dir(fsys.Root + p))
	if len(ents) != 1 {
		t.Errorf("temp files left behind: %v", ents)
	}
	if _, _, err := LoadInfo(fsys.Root + p); err != nil {
		t.Errorf("reload: %v", err)
	}
}

// With the root check active, a file written by us must pass it: the writer's
// own uid is reported as owner 0 here, since tests do not run as root.
func TestWriteEnv_PassesRootTrustCheck(t *testing.T) {
	clearEnv(t)
	geteuid = func() int { return 0 }
	fileOwner = func(path string) (uint32, os.FileMode, error) {
		fi, err := os.Stat(path)
		if err != nil {
			return 0, 0, err
		}
		return 0, fi.Mode().Perm(), nil
	}
	fsys := sys.FS{Root: t.TempDir()}
	if _, _, err := WriteEnv(fsys, "/etc/lazypivpn/.env", []Update{{"LAZYPIVPN_UNIT", "openvpn@other"}}); err != nil {
		t.Fatal(err)
	}
	di, err := os.Stat(fsys.Root + "/etc/lazypivpn")
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Errorf("dir: %v %v", di, err)
	}
}

func TestWriteEnv_CreatesWhenMissing(t *testing.T) {
	clearEnv(t)
	fsys := sys.FS{Root: t.TempDir()}
	c, _, err := WriteEnv(fsys, "/etc/lazypivpn/.env", []Update{{"LAZYPIVPN_UNIT", "openvpn@other"}})
	if err != nil {
		t.Fatal(err)
	}
	if c.Unit != "openvpn@other" {
		t.Errorf("unit %q", c.Unit)
	}
	b, err := os.ReadFile(fsys.Root + "/etc/lazypivpn/.env")
	if err != nil || string(b) != "LAZYPIVPN_UNIT=openvpn@other\n" {
		t.Fatalf("%q %v", b, err)
	}
}

func TestWriteEnv_InvalidResultIsRolledBack(t *testing.T) {
	clearEnv(t)
	fsys := sys.FS{Root: t.TempDir()}
	const p = "/x/.env"
	old := "LAZYPIVPN_UNIT=openvpn@server\n"
	_ = fsys.WriteFile(p, []byte(old), 0o600)
	if _, _, err := WriteEnv(fsys, p, []Update{{"LAZYPIVPN_CCD_DIR", "relative/dir"}}); err == nil {
		t.Fatal("relative path accepted")
	}
	if b, _ := os.ReadFile(fsys.Root + p); string(b) != old {
		t.Errorf("file changed: %q", b)
	}
}

func TestInfo_Source(t *testing.T) {
	clearEnv(t)
	f := filepath.Join(t.TempDir(), ".env")
	_ = os.WriteFile(f, []byte("LAZYPIVPN_SSH_TARGET=pi@192.0.2.10\nLAZYPIVPN_UNIT=openvpn@x\nLAZYPIVPN_BACKEND=\n"), 0o600)
	t.Setenv("LAZYPIVPN_UNIT", "openvpn@env")
	_, info, err := LoadInfo(f)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"LAZYPIVPN_SSH_TARGET": "file", "LAZYPIVPN_UNIT": "environment",
		"LAZYPIVPN_BACKEND": "default", "LAZYPIVPN_CCD_DIR": "default",
	} {
		if got := info.Source(k); got != want {
			t.Errorf("%s: %s want %s", k, got, want)
		}
	}
	if info.File != f {
		t.Errorf("file %q", info.File)
	}
}

func TestValidateValue(t *testing.T) {
	bad := map[string]string{
		"LAZYPIVPN_CCD_DIR": "rel/dir", "LAZYPIVPN_SSH_TARGET": "nohost", "LAZYPIVPN_UNIT": "a b",
		"LAZYPIVPN_BACKEND": "wireguard", "LAZYPIVPN_CHAIN": "x y",
	}
	for k, v := range bad {
		if ValidateValue(k, v) == nil {
			t.Errorf("%s=%q accepted", k, v)
		}
	}
	for _, k := range Keys {
		if ValidateValue(k.Name, "") != nil {
			t.Errorf("%s: empty rejected", k.Name)
		}
	}
	if err := ValidateValue("LAZYPIVPN_BACKEND", "pivpn"); err != nil {
		t.Error(err)
	}
}

func TestWriteEnv_RollbackRestoresModeAndSaysSo(t *testing.T) {
	clearEnv(t)
	fsys := sys.FS{Root: t.TempDir()}
	const p = "/x/.env"
	old := "LAZYPIVPN_UNIT=openvpn@server\n"
	_ = fsys.WriteFile(p, []byte(old), 0o640)
	_, _, err := WriteEnv(fsys, p, []Update{{"LAZYPIVPN_CCD_DIR", "relative/dir"}})
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("err = %v", err)
	}
	fi, _ := os.Stat(fsys.Root + p)
	if b, _ := os.ReadFile(fsys.Root + p); string(b) != old || fi.Mode().Perm() != 0o640 {
		t.Errorf("not restored: %q %o", b, fi.Mode().Perm())
	}
}

func TestWriteEnv_RollbackFailureIsReported(t *testing.T) {
	clearEnv(t)
	boom := errors.New("disk on fire")
	oldRestore := restoreFile
	restoreFile = func(sys.FS, string, []byte, fs.FileMode, bool) error { return boom }
	t.Cleanup(func() { restoreFile = oldRestore })
	fsys := sys.FS{Root: t.TempDir()}
	const p = "/x/.env"
	_ = fsys.WriteFile(p, []byte("LAZYPIVPN_UNIT=openvpn@server\n"), 0o600)
	_, _, err := WriteEnv(fsys, p, []Update{{"LAZYPIVPN_CCD_DIR", "relative/dir"}})
	if err == nil || strings.Contains(err.Error(), "nothing was changed") ||
		!strings.Contains(err.Error(), "restoring "+p+" failed") || !errors.Is(err, boom) ||
		!strings.Contains(err.Error(), "bad state") {
		t.Fatalf("err = %v", err)
	}
}

func TestWriteEnv_ReadOnlyKeys(t *testing.T) {
	clearEnv(t)
	if _, err := RenderEnv(nil, []Update{{"LAZYPIVPN_CHAIN", "OTHER"}}); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Errorf("chain: %v", err)
	}
	t.Setenv("LAZYPIVPN_UNIT", "openvpn@env")
	if _, err := RenderEnv(nil, []Update{{"LAZYPIVPN_UNIT", "openvpn@x"}}); err == nil || !strings.Contains(err.Error(), "environment") {
		t.Errorf("env key: %v", err)
	}
	fsys := sys.FS{Root: t.TempDir()}
	if _, _, err := WriteEnv(fsys, "/a/.env", []Update{{"LAZYPIVPN_CHAIN", "OTHER"}}); err == nil {
		t.Error("WriteEnv accepted CHAIN")
	}
	if _, err := os.Stat(fsys.Root + "/a/.env"); err == nil {
		t.Error("file created despite error")
	}
}

func TestWriteEnvChecked_RefusesChangedFile(t *testing.T) {
	clearEnv(t)
	fsys := sys.FS{Root: t.TempDir()}
	const p = "/x/.env"
	_ = fsys.WriteFile(p, []byte("LAZYPIVPN_UNIT=a\n"), 0o600)
	_, _, err := WriteEnvChecked(fsys, p, []Update{{"LAZYPIVPN_UNIT", "b"}}, []byte("LAZYPIVPN_UNIT=z\n"))
	if !errors.Is(err, ErrEnvChanged) {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(fsys.Root + p); string(b) != "LAZYPIVPN_UNIT=a\n" {
		t.Errorf("written: %q", b)
	}
}

func TestValidateValue_NoLeadingDash(t *testing.T) {
	for k, v := range map[string]string{"LAZYPIVPN_UNIT": "--help", "LAZYPIVPN_SSH_TARGET": "-F@host"} {
		if ValidateValue(k, v) == nil {
			t.Errorf("%s=%q accepted", k, v)
		}
	}
	if ValidateValue("LAZYPIVPN_SSH_TARGET", "pi@-host") != nil {
		// host part also must start alphanumeric
		return
	}
	t.Error("host with leading dash accepted")
}
