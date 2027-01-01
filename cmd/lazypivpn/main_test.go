package main

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/backend/detect"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/core"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
	"github.com/Menno-Gijzen/LazyPiVPN/testdata"
)

// The embedded demo must load on any machine, also one with its own settings.
func TestDemoLoads(t *testing.T) {
	t.Setenv("LAZYPIVPN_SERVER_CONF", "/does/not/exist.conf")
	t.Setenv("LAZYPIVPN_SSH_TARGET", "real-user@real-host")
	dir := t.TempDir()
	if err := copyTree(testdata.Demo(), dir); err != nil {
		t.Fatal(err)
	}
	env, err := demoConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.LoadInfo(env)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSHTarget != "pi@example.com" {
		t.Errorf("SSHTarget = %q, want the demo's own", cfg.SSHTarget)
	}
	fsys := sys.FS{Root: dir}
	b, err := detect.Detect(cfg, fsys)
	if err != nil {
		t.Fatal(err)
	}
	now := demoClock()
	snap, err := core.New(cfg, b, fsys, &sys.FixtureRunner{Dir: dir}, now).Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	connected := 0
	for _, p := range snap.Profiles {
		if p.Session == nil {
			continue
		}
		connected++
		if d := now().Sub(p.Session.Since); d < 0 || d > 24*time.Hour {
			t.Errorf("%s connected for %v, want between 0 and 24h", p.Name, d)
		}
	}
	if connected != 3 {
		t.Errorf("%d connected profiles, want 3", connected)
	}
}

func TestDemoClockStartsAtDemoData(t *testing.T) {
	if d := demoClock()().Sub(demoStart); d < 0 || d > time.Minute {
		t.Errorf("demo clock is %v after demoStart", d)
	}
}

func TestCheckFlags(t *testing.T) {
	for _, c := range []struct {
		demo         bool
		fixture, env string
		ok           bool
	}{
		{true, "", "", true}, {false, "dir", "file", true}, {false, "", "", true},
		{true, "dir", "", false}, {true, "", "file", false},
	} {
		if err := checkFlags(c.demo, c.fixture, c.env); (err == nil) != c.ok {
			t.Errorf("checkFlags(%v, %q, %q) = %v", c.demo, c.fixture, c.env, err)
		}
	}
}

func TestCopyTreeMissingSource(t *testing.T) {
	if err := copyTree(os.DirFS("no-such-dir"), t.TempDir()); err == nil {
		t.Error("no error for a missing directory")
	}
}

func TestVersionString(t *testing.T) {
	old := version
	defer func() { version = old }()
	version = "v1.2.3"
	if got := versionString(); got != "v1.2.3" {
		t.Errorf("got %q, want the version set at build time", got)
	}
	version = ""
	if versionString() == "" {
		t.Error("empty version without build flags")
	}
}
