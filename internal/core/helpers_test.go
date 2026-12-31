package core

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/backend/detect"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

var testNow = time.Date(2026, 12, 30, 20, 30, 0, 0, time.UTC)

const (
	journalCmd = "journalctl -u openvpn@server -o short-iso --no-pager --since -180d"
	ipOut      = "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n3: tun0    inet 10.8.0.1/24 scope global tun0\n"
)

// copyTree copies the fixture root into a temp dir.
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

func ok() sys.FakeResp { return sys.FakeResp{} }

func absent() sys.FakeResp { return sys.FakeResp{Err: &sys.ExitError{Code: 1}} }

// baseResponses answers every command Snapshot runs; all hooks present.
func baseResponses() map[string]sys.FakeResp {
	journal, _ := os.ReadFile("../../testdata/journal.txt")
	m := map[string]sys.FakeResp{
		"systemctl is-active openvpn@server": {Out: []byte("active\n")},
		"ip -4 -o addr show":                 {Out: []byte(ipOut)},
		journalCmd:                           {Out: journal},
	}
	for _, k := range []string{
		"-S", "-S LAZYPIVPN", "-S LAZYPIVPN-IN", "-S DOCKER-USER",
		"-C FORWARD -i tun0 -j LAZYPIVPN", "-C DOCKER-USER -i tun0 -j LAZYPIVPN",
		"-C INPUT -i tun0 -j LAZYPIVPN-IN",
	} {
		m["iptables -w "+k] = ok()
	}
	return m
}

type env struct {
	svc  *Service
	fake *sys.FakeRunner
	root string
	fsys sys.FS
	now  time.Time // injected clock; assign to advance
}

func newEnv(t *testing.T, mutate func(root string, resp map[string]sys.FakeResp)) *env {
	t.Helper()
	root := copyTree(t)
	resp := baseResponses()
	if mutate != nil {
		mutate(root, resp)
	}
	fsys := sys.FS{Root: root}
	cfg := config.Config{
		Chain: "LAZYPIVPN", BackupDir: "/var/backups/lazypivpn", ChangeLog: "/var/log/lazypivpn.log",
		Backend: "pivpn", Unit: "openvpn@server",
	}
	b, err := detect.Detect(cfg, fsys)
	if err != nil {
		t.Fatal(err)
	}
	fake := &sys.FakeRunner{Responses: resp}
	e := &env{fake: fake, root: root, fsys: fsys, now: testNow}
	e.svc = New(cfg, b, fsys, fake, func() time.Time { return e.now })
	return e
}

func (e *env) snapshot(t *testing.T) Snapshot {
	t.Helper()
	s, err := e.svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *env) read(t *testing.T, p string) string {
	t.Helper()
	b, err := e.fsys.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func summaries(p model.Plan) string {
	var s []string
	for _, c := range p.Changes {
		s = append(s, string(c.Kind)+": "+c.Summary)
	}
	return strings.Join(s, "\n")
}

// allowCommands makes every command in the plan succeed.
func allowCommands(e *env, p model.Plan) {
	for _, c := range p.Changes {
		if c.Kind == "command" {
			e.fake.Responses[strings.Join(c.Args, " ")] = ok()
		}
	}
}

func snapProfiles(names ...string) []model.Profile {
	var out []model.Profile
	for _, n := range names {
		out = append(out, model.Profile{Name: n})
	}
	return out
}

func itoa(n int) string { return strconv.Itoa(n) }
