package core

import (
	"context"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

func addLimited(t *testing.T, e *env) model.Plan {
	t.Helper()
	e.snapshot(t)
	p, err := e.svc.PlanAddLimited("guest-2", 1080, "", netip.Addr{}, []model.Target{tgt("192.0.2.30", "tcp", 80)})
	if err != nil {
		t.Fatal(err)
	}
	allowCommands(e, p)
	return p
}

func TestApply_Success(t *testing.T) {
	e := newEnv(t, nil)
	p := addLimited(t, e)
	done, err := e.svc.Apply(context.Background(), p)
	if err != nil || done != len(p.Changes) {
		t.Fatalf("done=%d err=%v", done, err)
	}
	if !strings.Contains(e.read(t, "/etc/openvpn/ccd/guest-2"), "ifconfig-push 10.8.0.4") { // .3 is held by a live session
		t.Error("ccd not written")
	}
	rules := e.read(t, "/etc/iptables/rules.v4")
	if !strings.Contains(rules, "lazypivpn:guest-2") || !strings.Contains(rules, "lazypivpn:guest-tablet") {
		t.Errorf("rules.v4:\n%s", rules)
	}
	bk := e.read(t, "/var/backups/lazypivpn/rules.v4.20261230-203000")
	if strings.Contains(bk, "guest-2") {
		t.Error("backup must hold the old rules")
	}
	log := e.read(t, "/var/log/lazypivpn.log")
	if n := strings.Count(log, "\n"); n != len(p.Changes) {
		t.Errorf("log has %d lines, want %d:\n%s", n, len(p.Changes), log)
	}
	if !strings.HasPrefix(log, "2026-12-30T20:30:00Z ") || !strings.Contains(log, p.Title) {
		t.Errorf("log format:\n%s", log)
	}
	// the restore commands got their stdin
	for i, c := range e.fake.Calls {
		if c[0] == "iptables-restore" && e.fake.Stdins[i] == "" {
			t.Errorf("call %v has no stdin", c)
		}
	}
}

func TestApply_StopsAtFirstError(t *testing.T) {
	e := newEnv(t, nil)
	p := addLimited(t, e)
	e.fake.Responses["iptables-restore --test"] = sys.FakeResp{Err: &sys.ExitError{Code: 1}}
	before := e.read(t, "/etc/iptables/rules.v4")
	idx := -1
	for i, c := range p.Changes {
		if c.Kind == "command" && len(c.Args) == 2 && c.Args[1] == "--test" {
			idx = i
		}
	}
	done, err := e.svc.Apply(context.Background(), p)
	if err == nil || done != idx {
		t.Fatalf("done=%d want %d err=%v", done, idx, err)
	}
	if e.read(t, "/etc/iptables/rules.v4") != before {
		t.Error("rules.v4 changed after failed --test")
	}
	log := e.read(t, "/var/log/lazypivpn.log")
	if n := strings.Count(log, "\n"); n != idx {
		t.Errorf("log has %d lines, want %d:\n%s", n, idx, log)
	}
	if strings.Contains(log, "Validate") {
		t.Error("failed change was logged")
	}
	// I1: a rejected rules.v4 stops the plan before any live change
	if idx != 1 {
		t.Errorf("--test is change %d, want 1 (right after the backup)", idx)
	}
	for _, c := range e.fake.Calls {
		if c[0] == "pivpn" || (c[0] == "iptables-restore" && c[1] == "--noflush") || (c[0] == "iptables" && c[2] == "-I") {
			t.Errorf("live change %v ran after a failed --test", c)
		}
	}
	if _, err := e.fsys.Stat("/etc/openvpn/ccd/guest-2"); err == nil {
		t.Error("ccd written after a failed --test")
	}
}

// hookRunner runs before() ahead of the wrapped call (to change files mid-plan).
type hookRunner struct {
	*sys.FakeRunner
	before func(name string)
}

func (h hookRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	h.before(name)
	return h.FakeRunner.Run(ctx, name, args...)
}

func (h hookRunner) RunStdin(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	h.before(name)
	return h.FakeRunner.RunStdin(ctx, stdin, name, args...)
}

func TestApply_RulesV4ChangedMidPlanIsNotOverwritten(t *testing.T) {
	e := newEnv(t, nil)
	p := addLimited(t, e)
	edited := e.read(t, "/etc/iptables/rules.v4") + "# edited while the plan ran\n"
	e.svc.r = hookRunner{e.fake, func(name string) {
		if name == "pivpn" {
			e.fsys.WriteFile("/etc/iptables/rules.v4", []byte(edited), 0o640)
		}
	}}
	done, err := e.svc.Apply(context.Background(), p)
	if err == nil || !strings.Contains(err.Error(), "not written") || done != len(p.Changes)-1 {
		t.Fatalf("done=%d/%d err=%v", done, len(p.Changes), err)
	}
	if e.read(t, "/etc/iptables/rules.v4") != edited {
		t.Error("concurrent edit overwritten")
	}
}

func TestApply_StalePlanGuard(t *testing.T) {
	e := newEnv(t, nil)
	p := addLimited(t, e)
	calls := len(e.fake.Calls)
	// somebody edits rules.v4 between planning and applying
	changed := e.read(t, "/etc/iptables/rules.v4") + "# edited by hand\n"
	if err := e.fsys.WriteFile("/etc/iptables/rules.v4", []byte(changed), 0o640); err != nil {
		t.Fatal(err)
	}
	done, err := e.svc.Apply(context.Background(), p)
	if err == nil || !strings.Contains(err.Error(), "changed since") || done != 0 {
		t.Fatalf("done=%d err=%v", done, err)
	}
	if len(e.fake.Calls) != calls {
		t.Errorf("commands ran for a stale plan: %v", e.fake.Calls[calls:])
	}
	if _, err := e.fsys.Stat("/etc/openvpn/ccd/guest-2"); err == nil {
		t.Error("ccd written for stale plan")
	}
	if e.read(t, "/etc/iptables/rules.v4") != changed {
		t.Error("stale plan overwrote the file")
	}
}

func TestApply_StaleCCDGuard(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	p, err := e.svc.PlanRevoke("guest-tablet")
	if err != nil {
		t.Fatal(err)
	}
	allowCommands(e, p)
	e.fsys.WriteFile("/etc/openvpn/ccd/guest-tablet", []byte("ifconfig-push 10.8.0.6 255.255.255.0\n# edited\n"), 0o644)
	calls := len(e.fake.Calls)
	if done, err := e.svc.Apply(context.Background(), p); err == nil || done != 0 || len(e.fake.Calls) != calls {
		t.Fatalf("done=%d err=%v", done, err)
	}
}

func TestApply_RepairHooksGuarded(t *testing.T) {
	e := newEnv(t, func(_ string, r map[string]sys.FakeResp) {
		r["iptables -w -C FORWARD -i tun0 -j LAZYPIVPN"] = absent()
	})
	e.snapshot(t)
	p, err := e.svc.PlanRepairHooks()
	if err != nil {
		t.Fatal(err)
	}
	e.fsys.WriteFile("/etc/iptables/rules.v4", []byte(e.read(t, "/etc/iptables/rules.v4")+"# x\n"), 0o640)
	if done, err := e.svc.Apply(context.Background(), p); err == nil || done != 0 {
		t.Fatalf("done=%d err=%v", done, err)
	}
}

func TestApply_LogFailureDoesNotStopPlan(t *testing.T) {
	e := newEnv(t, nil)
	p := addLimited(t, e)
	// make the log path a directory so appends fail
	if err := os.MkdirAll(filepath.Join(e.root, "var/log/lazypivpn.log"), 0o755); err != nil {
		t.Fatal(err)
	}
	done, err := e.svc.Apply(context.Background(), p)
	if done != len(p.Changes) || err == nil || !strings.Contains(err.Error(), "change log") {
		t.Fatalf("done=%d/%d err=%v", done, len(p.Changes), err)
	}
	if !strings.Contains(e.read(t, "/etc/iptables/rules.v4"), "guest-2") {
		t.Error("plan not completed")
	}
}

func TestApply_TolerateExit1AndDelete(t *testing.T) {
	e := newEnv(t, func(_ string, r map[string]sys.FakeResp) {
		r["iptables -w -D FORWARD -s 1.2.3.4/32 -j DROP"] = sys.FakeResp{Out: []byte("iptables: Bad rule (does a matching rule exist in that chain?).\n"), Err: &sys.ExitError{Code: 1}}
		r["iptables -w -D FORWARD -s 5.6.7.8/32 -j DROP"] = sys.FakeResp{Err: &sys.ExitError{Code: 2}}
		r["iptables -w -D FORWARD -s 9.9.9.9/32 -j DROP"] = sys.FakeResp{Out: []byte("iptables: Resource temporarily unavailable.\n"), Err: &sys.ExitError{Code: 1}}
	})
	mk := func(spec string, tol bool) model.Plan {
		return model.Plan{Title: "t", Changes: []model.Change{
			{Kind: "command", Args: []string{"iptables", "-w", "-D", "FORWARD", "-s", spec, "-j", "DROP"}, TolerateExit1: tol, Summary: "del"},
			{Kind: "delete", Path: "/etc/openvpn/ccd/never-existed", Summary: "rm"},
		}}
	}
	if done, err := e.svc.Apply(context.Background(), mk("1.2.3.4/32", true)); err != nil || done != 2 {
		t.Fatalf("tolerated: done=%d err=%v", done, err)
	}
	if done, err := e.svc.Apply(context.Background(), mk("1.2.3.4/32", false)); err == nil || done != 0 {
		t.Fatalf("not tolerated: done=%d err=%v", done, err)
	}
	if done, err := e.svc.Apply(context.Background(), mk("9.9.9.9/32", true)); err == nil || done != 0 {
		t.Fatalf("other exit 1 must fail: done=%d err=%v", done, err)
	}
	if done, err := e.svc.Apply(context.Background(), mk("5.6.7.8/32", true)); err == nil || done != 0 {
		t.Fatalf("exit 2 must fail: done=%d err=%v", done, err)
	}
}

func TestApply_PrunesBackups(t *testing.T) {
	e := newEnv(t, nil)
	dir := filepath.Join(e.root, "var/backups/lazypivpn")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 25; i++ {
		p := filepath.Join(dir, "rules.v4."+time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC).Format("20060102-150405"))
		if err := os.WriteFile(p, []byte("x"), fs.FileMode(0o600)); err != nil {
			t.Fatal(err)
		}
		mt := time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC)
		os.Chtimes(p, mt, mt)
	}
	foreign := filepath.Join(dir, "notes.txt")
	os.WriteFile(foreign, []byte("keep"), 0o600)
	os.Chtimes(foreign, time.Unix(1, 0), time.Unix(1, 0))
	p := addLimited(t, e)
	if _, err := e.svc.Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	n := 0
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), "rules.v4.") {
			n++
		}
	}
	if n != 20 {
		t.Errorf("%d backups kept, want 20", n)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Error("foreign file in backup dir was removed")
	}
	if _, err := os.Stat(filepath.Join(dir, "rules.v4.20261230-203000")); err != nil {
		t.Error("newest backup pruned")
	}
}

func TestLogNote_AppendsLine(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.svc.LogNote("settings: LAZYPIVPN_UNIT a → b\nsecond"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.LogNote("again"); err != nil {
		t.Fatal(err)
	}
	want := "2026-12-30T20:30:00Z note | settings: LAZYPIVPN_UNIT a → b second\n2026-12-30T20:30:00Z note | again\n"
	if got := e.read(t, "/var/log/lazypivpn.log"); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
