package access

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

func argvs(cs []model.Change) []string {
	var out []string
	for _, c := range cs {
		out = append(out, strings.Join(c.Args, " "))
	}
	return out
}

func TestLivePlan_OnlyOwnChains(t *testing.T) {
	rules, err := RulesFor("LAZYPIVPN", "LAZYPIVPN-IN", "guest-tablet", ip("10.8.0.6"), limitedAccess(), nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LivePlan("LAZYPIVPN", "LAZYPIVPN-IN", rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 1 || plan[0].Kind != "command" {
		t.Fatalf("plan: %+v", plan)
	}
	if got := strings.Join(plan[0].Args, " "); got != "iptables-restore --noflush" {
		t.Errorf("args: %q", got)
	}
	c := plan[0].Content
	if !strings.HasPrefix(c, "*filter\n:LAZYPIVPN - [0:0]\n:LAZYPIVPN-IN - [0:0]\n-A ") || !strings.HasSuffix(c, "\nCOMMIT\n") {
		t.Errorf("content:\n%s", c)
	}
	if strings.Contains(c, "-F") || strings.Contains(c, "-X") || strings.Contains(c, "-N") {
		t.Errorf("flush/delete in payload:\n%s", c)
	}
	for _, l := range strings.Split(strings.TrimSpace(c), "\n") {
		switch {
		case l == "*filter" || l == "COMMIT" || strings.HasPrefix(l, ":LAZYPIVPN"):
		case strings.HasPrefix(l, "-A LAZYPIVPN ") || strings.HasPrefix(l, "-A LAZYPIVPN-IN "):
		default:
			t.Errorf("unexpected line %q", l)
		}
	}
	if !strings.Contains(c, `--comment "lazypivpn:guest-tablet:ha"`) {
		t.Errorf("comment not quoted:\n%s", c)
	}
}

func TestLivePlan_EmptyStillDeclaresChains(t *testing.T) {
	plan, err := LivePlan("C", "C-IN", nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan[0].Content != "*filter\n:C - [0:0]\n:C-IN - [0:0]\nCOMMIT\n" {
		t.Errorf("%q", plan[0].Content)
	}
}

func TestLivePlan_RejectsBadChains(t *testing.T) {
	if _, err := LivePlan("-F", "C-IN", nil); err == nil {
		t.Error("dash chain accepted")
	}
	if _, err := LivePlan("C", "C\nCOMMIT", nil); err == nil {
		t.Error("newline chain accepted")
	}
}

func exit1() error { return &sys.ExitError{Code: 1} }

func hookRunner(chains, forward, dockerSExists, dockerC, input bool) *sys.FakeRunner {
	resp := func(ok bool) sys.FakeResp {
		if ok {
			return sys.FakeResp{}
		}
		return sys.FakeResp{Err: exit1()}
	}
	return &sys.FakeRunner{Responses: map[string]sys.FakeResp{
		"iptables -w -S LAZYPIVPN":                        resp(chains),
		"iptables -w -S LAZYPIVPN-IN":                     resp(chains),
		"iptables -w -C FORWARD -i tun0 -j LAZYPIVPN":     resp(forward),
		"iptables -w -S DOCKER-USER":                      resp(dockerSExists),
		"iptables -w -C DOCKER-USER -i tun0 -j LAZYPIVPN": resp(dockerC),
		"iptables -w -C INPUT -i tun0 -j LAZYPIVPN-IN":    resp(input),
	}}
}

func TestHooks_MissingProducesRepairPlan(t *testing.T) {
	f := hookRunner(true, false, true, false, true)
	h, err := HookState(context.Background(), f, "LAZYPIVPN", "LAZYPIVPN-IN", "tun0")
	if err != nil {
		t.Fatal(err)
	}
	if h.Forward || h.DockerUser || !h.Input || !h.DockerUserExists {
		t.Fatalf("hooks: %+v", h)
	}
	plan, err := HookPlan(h, "LAZYPIVPN", "LAZYPIVPN-IN", "tun0")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"iptables -w -I FORWARD 1 -i tun0 -j LAZYPIVPN",
		"iptables -w -I DOCKER-USER 1 -i tun0 -j LAZYPIVPN",
	}
	if strings.Join(argvs(plan), "|") != strings.Join(want, "|") {
		t.Errorf("plan %v", argvs(plan))
	}
	for _, c := range plan {
		if c.Kind != "command" || c.Summary == "" {
			t.Errorf("change %+v", c)
		}
	}
}

func TestHooks_NoDockerUser(t *testing.T) {
	f := hookRunner(true, true, false, false, false)
	h, err := HookState(context.Background(), f, "LAZYPIVPN", "LAZYPIVPN-IN", "tun0")
	if err != nil {
		t.Fatal(err)
	}
	if h.DockerUserExists || h.DockerUser {
		t.Fatalf("hooks: %+v", h)
	}
	plan, _ := HookPlan(h, "LAZYPIVPN", "LAZYPIVPN-IN", "tun0")
	if got := strings.Join(argvs(plan), "|"); got != "iptables -w -I INPUT 1 -i tun0 -j LAZYPIVPN-IN" {
		t.Errorf("plan %v", got)
	}
}

func TestHooks_AllPresentNoPlan(t *testing.T) {
	f := hookRunner(true, true, true, true, true)
	h, err := HookState(context.Background(), f, "LAZYPIVPN", "LAZYPIVPN-IN", "tun0")
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := HookPlan(h, "LAZYPIVPN", "LAZYPIVPN-IN", "tun0")
	if len(plan) != 0 {
		t.Errorf("plan %v", argvs(plan))
	}
}

func TestHooks_MissingOwnChainsSkipsCheck(t *testing.T) {
	f := hookRunner(false, true, true, true, true)
	h, err := HookState(context.Background(), f, "LAZYPIVPN", "LAZYPIVPN-IN", "tun0")
	if err != nil {
		t.Fatal(err)
	}
	if h.Forward || h.DockerUser || h.Input || !h.DockerUserExists {
		t.Fatalf("hooks: %+v", h)
	}
	for _, c := range f.Calls {
		if strings.Contains(strings.Join(c, " "), " -C ") {
			t.Errorf("-C attempted: %v", c)
		}
	}
	plan, _ := HookPlan(h, "LAZYPIVPN", "LAZYPIVPN-IN", "tun0")
	if len(plan) != 3 {
		t.Errorf("plan %v", argvs(plan))
	}
}

func TestHooks_OnlyExit1IsAbsent(t *testing.T) {
	for name, err := range map[string]error{
		"lock contention": &sys.ExitError{Code: 4},
		"usage":           &sys.ExitError{Code: 2},
		"signal":          &sys.ExitError{Code: -1},
	} {
		f := hookRunner(true, true, true, true, true)
		f.Responses["iptables -w -C FORWARD -i tun0 -j LAZYPIVPN"] = sys.FakeResp{Err: err}
		if _, e := HookState(context.Background(), f, "LAZYPIVPN", "LAZYPIVPN-IN", "tun0"); e == nil {
			t.Errorf("%s treated as absent", name)
		}
	}
	f := hookRunner(true, true, true, true, true)
	f.Responses["iptables -w -S LAZYPIVPN"] = sys.FakeResp{Err: &sys.ExitError{Code: 4}}
	if _, e := HookState(context.Background(), f, "LAZYPIVPN", "LAZYPIVPN-IN", "tun0"); e == nil {
		t.Error("-S exit 4 treated as absent")
	}
}

func TestHooks_ExecFailureIsError(t *testing.T) {
	f := hookRunner(true, true, true, true, true)
	f.Responses["iptables -w -C FORWARD -i tun0 -j LAZYPIVPN"] = sys.FakeResp{Err: errors.New(`exec: "iptables": executable file not found in $PATH`)}
	if _, err := HookState(context.Background(), f, "LAZYPIVPN", "LAZYPIVPN-IN", "tun0"); err == nil {
		t.Error("exec failure swallowed")
	}
}

func TestHooks_RejectsUnsafeArgs(t *testing.T) {
	f := &sys.FakeRunner{}
	for _, c := range [][3]string{{"-X", "IN", "tun0"}, {"C", "-F", "tun0"}, {"C", "IN", "-o"}, {"C", "IN", "tun0 x"}} {
		if _, err := HookState(context.Background(), f, c[0], c[1], c[2]); err == nil {
			t.Errorf("HookState %v accepted", c)
		}
		if _, err := HookPlan(Hooks{}, c[0], c[1], c[2]); err == nil {
			t.Errorf("HookPlan %v accepted", c)
		}
	}
	if len(f.Calls) != 0 {
		t.Errorf("commands ran: %v", f.Calls)
	}
}

func TestIsExit(t *testing.T) {
	if !sys.IsExit(exit1()) || sys.IsExit(errors.New("x")) || sys.IsExit(nil) {
		t.Error("IsExit wrong")
	}
	// the real ExecRunner reports non-zero exits as exit errors
	_, err := sys.ExecRunner{}.Run(context.Background(), "false")
	if !sys.IsExit(err) {
		t.Errorf("false: %v", err)
	}
	_, err = sys.ExecRunner{}.Run(context.Background(), "lazypivpn-no-such-binary")
	if err == nil || sys.IsExit(err) {
		t.Errorf("missing binary: %v", err)
	}
}

func TestExitCode(t *testing.T) {
	if c, ok := sys.ExitCode(&sys.ExitError{Code: 4}); !ok || c != 4 {
		t.Error("fake")
	}
	_, err := sys.ExecRunner{}.Run(context.Background(), "sh", "-c", "exit 3")
	if c, ok := sys.ExitCode(err); !ok || c != 3 {
		t.Errorf("real: %d %v", c, ok)
	}
	if _, ok := sys.ExitCode(errors.New("x")); ok {
		t.Error("non-exit")
	}
}

func TestChainNames_RejectForeign(t *testing.T) {
	for _, c := range [][2]string{
		{"FORWARD", "X-IN"}, {"X", "input"}, {"OUTPUT", "X-IN"}, {"PREROUTING", "X"}, {"POSTROUTING", "X"},
		{"DOCKER", "X-IN"}, {"X", "docker-user"}, {"Docker-Isolation", "X"}, {"SAME", "SAME"},
	} {
		if _, err := LivePlan(c[0], c[1], nil); err == nil {
			t.Errorf("LivePlan %v", c)
		}
		if _, err := HookPlan(Hooks{}, c[0], c[1], "tun0"); err == nil {
			t.Errorf("HookPlan %v", c)
		}
		if _, err := HookState(context.Background(), &sys.FakeRunner{}, c[0], c[1], "tun0"); err == nil {
			t.Errorf("HookState %v", c)
		}
		if _, err := RenderBlock(c[0], c[1], "tun0", nil, DockerNone); err == nil {
			t.Errorf("RenderBlock %v", c)
		}
	}
}

func TestPersistPlan_EnforcesDockerUserJump(t *testing.T) {
	fsys := sys.FS{Root: t.TempDir()}
	withDocker := "*filter\n:INPUT DROP [0:0]\n:DOCKER-USER - [0:0]\nCOMMIT\n"
	fsys.WriteFile("/etc/iptables/rules.v4", []byte(withDocker), 0o640)
	no, _ := RenderBlock("LAZYPIVPN", "LAZYPIVPN-IN", "tun0", nil, DockerNone)
	yes, _ := RenderBlock("LAZYPIVPN", "LAZYPIVPN-IN", "tun0", nil, DockerJump)
	if _, err := PersistPlan(fsys, "/etc/iptables/rules.v4", no, "/b", time.Now()); err == nil {
		t.Error("block without DOCKER-USER jump accepted")
	}
	if _, err := PersistPlan(fsys, "/etc/iptables/rules.v4", yes, "/b", time.Now()); err != nil {
		t.Error(err)
	}
	// no Docker chain: block without the jump is fine
	fsys.WriteFile("/etc/iptables/rules.v4", []byte(oldRules), 0o640)
	if _, err := PersistPlan(fsys, "/etc/iptables/rules.v4", no, "/b", time.Now()); err != nil {
		t.Error(err)
	}
}

func TestRunStdin(t *testing.T) {
	out, err := sys.ExecRunner{}.RunStdin(context.Background(), "hello\n", "cat")
	if err != nil || string(out) != "hello\n" {
		t.Errorf("out=%q err=%v", out, err)
	}
	f := &sys.FakeRunner{Responses: map[string]sys.FakeResp{"x --y": {}}}
	f.RunStdin(context.Background(), "data", "x", "--y")
	if len(f.Stdins) != 1 || f.Stdins[0] != "data" || strings.Join(f.Calls[0], " ") != "x --y" {
		t.Errorf("fake: %+v %+v", f.Calls, f.Stdins)
	}
	d := &sys.DryRunner{}
	if _, err := d.RunStdin(context.Background(), "data", "x"); err != nil || len(d.Calls) != 1 || d.Stdins[0] != "data" {
		t.Errorf("dry: %+v", d)
	}
}

const oldRules = "*filter\n:INPUT DROP [0:0]\nCOMMIT\n"

func TestPersistPlan_BackupFirst(t *testing.T) {
	root := t.TempDir()
	fsys := sys.FS{Root: root}
	if err := fsys.WriteFile("/etc/iptables/rules.v4", []byte(oldRules), 0o640); err != nil {
		t.Fatal(err)
	}
	block, err := RenderBlock("LAZYPIVPN", "LAZYPIVPN-IN", "tun0", nil, DockerNone)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 30, 13, 4, 5, 0, time.UTC)
	plan, err := PersistPlan(fsys, "/etc/iptables/rules.v4", block, "/var/backups/lazypivpn", now)
	if err != nil {
		t.Fatal(err)
	}
	b, c, w := plan.Backup, plan.Test, plan.Write
	if pr := plan.Prep(); len(pr) != 2 || pr[0].Path != b.Path || pr[1].Args[1] != "--test" {
		t.Errorf("prep: %+v", pr)
	}
	if b.Kind != "write" || b.Path != "/var/backups/lazypivpn/rules.v4.20261230-130405" || b.Content != oldRules {
		t.Errorf("backup: %+v", b)
	}
	if c.Kind != "command" || strings.Join(c.Args, " ") != "iptables-restore --test" {
		t.Errorf("test: %+v", c)
	}
	if w.Kind != "write" || w.Path != "/etc/iptables/rules.v4" || w.Perm != 0o640 {
		t.Errorf("write: %+v", w)
	}
	if c.Content != w.Content || !strings.Contains(w.Content, "# BEGIN lazypivpn") || !strings.HasPrefix(w.Content, "*filter\n:INPUT DROP") {
		t.Errorf("content:\n%s", w.Content)
	}
	for _, ch := range []model.Change{b, c, w} {
		if ch.Summary == "" {
			t.Errorf("no summary: %+v", ch)
		}
	}
	// nothing was written by planning
	if got, _ := fsys.ReadFile("/etc/iptables/rules.v4"); string(got) != oldRules {
		t.Error("PersistPlan mutated rules.v4")
	}
}

func TestPersistPlan_Errors(t *testing.T) {
	fsys := sys.FS{Root: t.TempDir()}
	if _, err := PersistPlan(fsys, "/etc/iptables/rules.v4", "x\n", "/b", time.Now()); err == nil {
		t.Error("missing rules.v4 accepted")
	}
	fsys.WriteFile("/etc/iptables/rules.v4", []byte("*filter\n"), 0o640)
	if _, err := PersistPlan(fsys, "/etc/iptables/rules.v4", "x\n", "/b", time.Now()); err == nil {
		t.Error("rules.v4 with an unfinished *filter accepted")
	}
}

func TestPersistPlan_SaysWhenItAddsTheFilterTable(t *testing.T) {
	fsys := sys.FS{Root: t.TempDir()}
	for old, want := range map[string]bool{"*nat\nCOMMIT\n": true, oldRules: false} {
		fsys.WriteFile("/etc/iptables/rules.v4", []byte(old), 0o640)
		p, err := PersistPlan(fsys, "/etc/iptables/rules.v4", "x\n", "/b", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(p.Write.Summary, "new *filter table"); got != want || p.Backup.Content != old {
			t.Errorf("%q: %q", old, p.Write.Summary)
		}
	}
}
