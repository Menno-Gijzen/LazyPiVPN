package sys

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFixtureRunner(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "journal.txt"), []byte("line1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &FixtureRunner{Dir: dir}
	ctx := context.Background()

	out, err := f.Run(ctx, "journalctl", "-u", "x", "--since", "-180d")
	if err != nil || string(out) != "line1\n" {
		t.Fatalf("journal: %q %v", out, err)
	}
	out, err = f.Run(ctx, "systemctl", "is-active", "openvpn@server")
	if err != nil || strings.TrimSpace(string(out)) != "active" {
		t.Fatalf("is-active: %q %v", out, err)
	}
	out, err = f.Run(ctx, "ip", "-4", "-o", "addr", "show")
	if err != nil || !strings.Contains(string(out), "192.0.2.") || !strings.Contains(string(out), "10.8.0.1/") {
		t.Fatalf("ip: %q %v", out, err)
	}
	if _, err := f.Run(ctx, "iptables", "-w", "-C", "FORWARD", "-i", "tun0", "-j", "X"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Run(ctx, "iptables", "-w", "-S", "X"); err != nil {
		t.Fatal(err)
	}
	if len(f.Calls) != 0 {
		t.Fatalf("read-only commands must not be recorded as writes: %v", f.Calls)
	}
	f.Run(ctx, "pivpn", "add", "-n", "x")
	f.Run(ctx, "iptables", "-w", "-I", "FORWARD", "-j", "X")
	f.RunStdin(ctx, "rules", "iptables-restore", "--noflush")
	f.Run(ctx, "iptables", "-D", "FORWARD", "-j", "X")
	if len(f.Calls) != 4 || f.Calls[0][0] != "pivpn" || f.Stdins[2] != "rules" {
		t.Fatalf("writes not recorded: %v %v", f.Calls, f.Stdins)
	}
}

func TestFixtureRunner_MissingJournalIsEmpty(t *testing.T) {
	f := &FixtureRunner{Dir: t.TempDir()}
	out, err := f.Run(context.Background(), "journalctl", "-u", "x")
	if err != nil || len(out) != 0 {
		t.Fatalf("%q %v", out, err)
	}
}

func TestFixtureRunner_RevokeMarksIndex(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "etc/openvpn/easy-rsa/pki/index.txt")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	other := "V\t280410120000Z\t\t0B\tunknown\t/CN=alice-laptop\n"
	if err := os.WriteFile(p, []byte("V\t280302120000Z\t\t0A\tunknown\t/CN=alice\n"+other), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &FixtureRunner{Dir: dir}
	if _, err := f.Run(context.Background(), "pivpn", "revoke", "-y", "alice"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if !strings.HasPrefix(string(b), "R\t280302120000Z\t") || !strings.HasSuffix(string(b), other) {
		t.Fatalf("index:\n%s", b)
	}
}

func TestFixtureRunner_AddShowsUpInIndex(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "etc/openvpn/easy-rsa/pki/index.txt")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	old := "V\t280302120000Z\t\t0A\tunknown\t/CN=alice\n"
	if err := os.WriteFile(p, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &FixtureRunner{Dir: dir, Now: func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }}
	if _, err := f.Run(context.Background(), "pivpn", "add", "-n", "tv", "nopass", "-d", "10"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if want := old + "V\t270111000000Z\t\t0B0001\tunknown\t/CN=tv\n"; string(b) != want {
		t.Fatalf("index:\n%q\nwant:\n%q", b, want)
	}
	if _, err := os.Stat(filepath.Join(dir, "home/pi/ovpns/tv.ovpn")); err != nil {
		t.Fatal(err)
	}
	// with a password: no "nopass"
	if _, err := f.RunStdin(context.Background(), "pw\npw\n", "pivpn", "add", "-n", "tv2", "-d", "10"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "V\t270111000000Z\t\t0B0002\tunknown\t/CN=tv2\n") {
		t.Fatalf("index:\n%q", b)
	}
}

func TestFixtureRunner_RestoreOvpn(t *testing.T) {
	dir := t.TempDir()
	f := &FixtureRunner{Dir: dir}
	ctx := context.Background()
	if _, err := f.Run(ctx, "pivpn", "add", "-o", "-n", "tv"); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "home/pi/ovpns/tv.ovpn")
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Run(ctx, "install", "-m", "640", "/etc/openvpn/easy-rsa/pki/tv.ovpn", "/home/pi/ovpns/tv.ovpn"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatal(err)
	}
}
