package core

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

func TestValidateName(t *testing.T) {
	existing := snapProfiles("alice-phone", "bob-laptop")
	for _, bad := range []string{"", " ", "a b", "../x", "-x", ".x", "a/b", "a\nb", "alice-phone", "bob-laptop", "ALICE-PHONE",
		strings.Repeat("a", 65), "x;rm", "$(x)"} {
		if err := ValidateName(bad, existing); err == nil {
			t.Errorf("ValidateName(%q) accepted", bad)
		}
	}
	for _, good := range []string{"alice-phone2", "bob.laptop", "x@home", "A", strings.Repeat("a", 64), "9lives_x"} {
		if err := ValidateName(good, existing); err != nil {
			t.Errorf("ValidateName(%q): %v", good, err)
		}
	}
}

func TestSnapshot_MergesSources(t *testing.T) {
	e := newEnv(t, nil)
	s := e.snapshot(t)
	if !s.Server.Running || s.Server.Backend != "pivpn" || s.Server.Port != 1194 || s.Server.Dev != "tun" {
		t.Fatalf("server %+v", s.Server)
	}
	by := map[string]int{}
	for i, p := range s.Profiles {
		by[p.Name] = i
	}
	if len(s.Profiles) != 3 {
		t.Fatalf("profiles %+v", s.Profiles)
	}
	a := s.Profiles[by["alice-phone"]]
	if a.Revoked || a.Session == nil || a.Session.RealAddr != "198.51.100.7:51172" || a.VPNIP != netip.MustParseAddr("10.8.0.2") {
		t.Errorf("alice %+v", a)
	}
	if a.OvpnPath != "/home/pi/ovpns/alice-phone.ovpn" || a.Access.Limited {
		t.Errorf("alice ovpn/access %+v", a)
	}
	b := s.Profiles[by["bob-laptop"]]
	if !b.Revoked || b.Session != nil || b.OvpnPath != "" {
		t.Errorf("bob %+v", b)
	}
	g := s.Profiles[by["guest-tablet"]]
	if !g.Access.Limited || len(g.Access.Targets) != 1 || g.VPNIP != netip.MustParseAddr("10.8.0.6") || g.OvpnPath != "" {
		t.Errorf("guest %+v", g)
	}
	if !a.LastSeenKnown || a.LastSeen.IsZero() || s.OldestLog.IsZero() || len(s.Log) == 0 {
		t.Errorf("journal merge: %+v oldest=%v", a, s.OldestLog)
	}
	if g.LastSeenKnown {
		t.Errorf("guest has no journal events")
	}
	if !s.Hooks.Forward || !s.Hooks.Input || !s.Hooks.DockerUser {
		t.Errorf("hooks %+v", s.Hooks)
	}
	if len(s.Warnings) != 0 {
		t.Errorf("warnings %v", s.Warnings)
	}
}

func TestSnapshot_MissingStatusAndJournal(t *testing.T) {
	e := newEnv(t, func(root string, resp map[string]sys.FakeResp) {
		resp[journalCmd] = sys.FakeResp{Err: &sys.ExitError{Code: 1}}
	})
	if err := e.fsys.Remove("/var/log/openvpn-status.log"); err != nil {
		t.Fatal(err)
	}
	s := e.snapshot(t)
	if len(s.Warnings) < 2 {
		t.Fatalf("want warnings for status and journal, got %v", s.Warnings)
	}
	for _, p := range s.Profiles {
		if p.LastSeenKnown || p.Session != nil {
			t.Errorf("%s: %+v", p.Name, p)
		}
	}
	if !s.OldestLog.IsZero() {
		t.Error("oldest log should be zero")
	}
}

func TestSnapshot_BadStatusRowIsWarning(t *testing.T) {
	e := newEnv(t, nil)
	st := e.read(t, "/var/log/openvpn-status.log")
	st = strings.Replace(st, "CLIENT_LIST\tbob-laptop\t198.51.100.9:40022\t10.8.0.3\t\t1000", "CLIENT_LIST\tbob-laptop\t198.51.100.9:40022\t10.8.0.3\t\tNaN", 1)
	if err := e.fsys.WriteFile("/var/log/openvpn-status.log", []byte(st), 0o644); err != nil {
		t.Fatal(err)
	}
	s := e.snapshot(t)
	if len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "status") {
		t.Fatalf("warnings %v", s.Warnings)
	}
	for _, p := range s.Profiles {
		if p.Name == "alice-phone" && p.Session == nil {
			t.Error("good row lost")
		}
	}
}

func TestSnapshot_ConfigWarnings(t *testing.T) {
	e := newEnv(t, nil)
	conf := e.read(t, "/etc/openvpn/server.conf") + "client-to-client\nserver-ipv6 fd00::/64\n"
	if err := e.fsys.WriteFile("/etc/openvpn/server.conf", []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	s := e.snapshot(t)
	var c2c, v6 bool
	for _, w := range s.Warnings {
		c2c = c2c || strings.Contains(w, "client-to-client")
		v6 = v6 || strings.Contains(w, "IPv6")
	}
	if !c2c || !v6 {
		t.Fatalf("warnings %v", s.Warnings)
	}
}

func TestSnapshot_MissingHooksReported(t *testing.T) {
	e := newEnv(t, func(_ string, r map[string]sys.FakeResp) {
		r["iptables -w -C FORWARD -i tun0 -j LAZYPIVPN"] = absent()
		r["iptables -w -C DOCKER-USER -i tun0 -j LAZYPIVPN"] = absent()
	})
	s := e.snapshot(t)
	if s.Hooks.Forward || s.Hooks.DockerUser || !s.Hooks.Input {
		t.Fatalf("hooks %+v", s.Hooks)
	}
	found := false
	for _, w := range s.Warnings {
		found = found || strings.Contains(w, "hook")
	}
	if !found {
		t.Fatalf("no hook warning: %v", s.Warnings)
	}
	p, err := e.svc.PlanRepairHooks()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summaries(p), "FORWARD") || !strings.Contains(summaries(p), "DOCKER-USER") || strings.Contains(summaries(p), "INPUT") {
		t.Fatalf("repair plan:\n%s", summaries(p))
	}
}

func journalCount(e *env, prefix string) int {
	n := 0
	for _, c := range e.fake.Calls {
		if c[0] == "journalctl" && strings.HasPrefix(strings.Join(c, " "), prefix) {
			n++
		}
	}
	return n
}

func TestSnapshot_JournalCachedAndIncremental(t *testing.T) {
	e := newEnv(t, nil)
	s1 := e.snapshot(t)
	if journalCount(e, journalCmd) != 1 {
		t.Fatal("first snapshot must read the full journal")
	}
	// newest cached event: 2026-12-28T11:00:00+01:00
	newest := time.Date(2026, 12, 28, 11, 0, 0, 0, time.FixedZone("", 3600)).Local().Format("2006-01-02 15:04:05")
	incr := "journalctl -u openvpn@server -o short-iso --no-pager --since " + newest
	e.fake.Responses[incr] = sys.FakeResp{Out: []byte(
		"2026-12-28T11:00:00+01:00 host ovpn-server[1012]: 198.51.100.9:39835 [bob-laptop] Inactivity timeout (--ping-restart), restarting\n" +
			"2026-12-30T21:00:00+01:00 host ovpn-server[1012]: 198.51.100.7:6256 [alice-phone] Peer Connection Initiated with [AF_INET]198.51.100.7:6256\n")}
	e.now = testNow.Add(5 * time.Second)
	s2 := e.snapshot(t)
	if len(e.fake.Calls) == 0 || journalCount(e, "journalctl") != 1 {
		t.Fatalf("journal re-read within 60s: %d", journalCount(e, "journalctl"))
	}
	if len(s2.Log) != len(s1.Log) {
		t.Error("cached log differs")
	}
	e.now = testNow.Add(61 * time.Second)
	s3 := e.snapshot(t)
	if journalCount(e, incr) != 1 || journalCount(e, "journalctl") != 2 {
		t.Fatalf("want one incremental read, calls: %v", e.fake.Calls)
	}
	if len(s3.Log) != len(s1.Log)+1 {
		t.Errorf("merge+dedupe: %d events, want %d", len(s3.Log), len(s1.Log)+1)
	}
	// force bypasses the TTL
	e.now = testNow.Add(62 * time.Second)
	if _, err := e.svc.SnapshotForce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if journalCount(e, "journalctl") != 3 {
		t.Error("force did not re-read the journal")
	}
}

// blockingRunner blocks the first call of block until release is closed.
type blockingRunner struct {
	mu      sync.Mutex
	fake    *sys.FakeRunner
	block   string
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return b.RunStdin(ctx, "", name, args...)
}

func (b *blockingRunner) RunStdin(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	if name == b.block {
		first := false
		b.once.Do(func() { first = true })
		if first {
			close(b.started)
			<-b.release
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.fake.RunStdin(ctx, stdin, name, args...)
}

// TestSnapshot_OlderResultNeverReplacesNewer pins M1: a snapshot that started
// before another one and finishes after it must not overwrite the cache.
func TestSnapshot_OlderResultNeverReplacesNewer(t *testing.T) {
	e := newEnv(t, nil)
	br := &blockingRunner{fake: e.fake, block: "ip", started: make(chan struct{}), release: make(chan struct{})}
	e.svc.r = br
	done := make(chan error)
	go func() { // slow tick refresh: reads the ccd files, then blocks
		_, err := e.svc.Snapshot(context.Background())
		done <- err
	}()
	<-br.started
	// meanwhile alice's ccd changes and a forced refresh (after an Apply) completes
	e.fsys.WriteFile("/etc/openvpn/ccd/alice-phone", []byte("ifconfig-push 10.8.0.9 255.255.255.0\n"), 0o644)
	if _, err := e.svc.SnapshotForce(context.Background()); err != nil {
		t.Fatal(err)
	}
	close(br.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	st, err := e.svc.snapshotState()
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := st.find("alice-phone"); p.VPNIP != netip.MustParseAddr("10.8.0.9") {
		t.Fatalf("older snapshot replaced the newer one: alice at %s", p.VPNIP)
	}
}

// A renewed certificate leaves the old one in the index.
func TestSnapshot_RenewedCertificateWins(t *testing.T) {
	const oldCert, newCert = "E\t250101000000Z\t\t0A1B40\tunknown\t/CN=carol\n", "V\t300101000000Z\t\t0A1B41\tunknown\t/CN=carol\n"
	for _, lines := range []string{oldCert + newCert, newCert + oldCert} {
		e := newEnv(t, nil)
		p := filepath.Join(e.root, "etc/openvpn/easy-rsa/pki/index.txt")
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, append(b, lines...), 0o644); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, pr := range e.snapshot(t).Profiles {
			if pr.Name == "carol" {
				found = true
				if pr.Expires.Year() != 2030 {
					t.Errorf("carol expires %v, want the renewed certificate's 2030", pr.Expires)
				}
			}
		}
		if !found {
			t.Error("carol missing")
		}
	}
}
