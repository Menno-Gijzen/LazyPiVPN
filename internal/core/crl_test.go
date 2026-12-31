package core

import (
	"os"
	"strings"
	"testing"
)

const crlPath = "/etc/openvpn/easy-rsa/pki/crl.pem"

// crlEnv writes a fake CRL with the given mode and makes the ids resolve to
// the file's own owner (uid/gid of the test process).
func crlEnv(t *testing.T, mode os.FileMode, extraConf string) *env {
	t.Helper()
	e := newEnv(t, nil)
	conf := e.read(t, "/etc/openvpn/server.conf") + extraConf
	if err := e.fsys.WriteFile("/etc/openvpn/server.conf", []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.fsys.WriteFile(crlPath, []byte("fake crl\n"), mode); err != nil {
		t.Fatal(err)
	}
	// "nobody"/"nogroup" are never the test process's ids
	e.svc.ids = idLookup{
		uid: func(string) (int, error) { return os.Getuid() + 12345, nil },
		gid: func(n string) (int, error) {
			if n == "ours" {
				return os.Getgid(), nil
			}
			return os.Getgid() + 12345, nil
		},
	}
	return e
}

func crlWarned(s Snapshot) bool {
	for _, w := range s.Warnings {
		if strings.HasPrefix(w, "OpenVPN cannot read its CRL (/etc/openvpn/easy-rsa/pki/crl.pem) — every client will be refused; press F to repair") {
			return true
		}
	}
	return false
}

func TestSnapshot_CRLWarning(t *testing.T) {
	if !crlWarned(crlEnv(t, 0o600, "user nobody\ngroup nogroup\n").snapshot(t)) {
		t.Error("0600 CRL with a dropped user: no warning")
	}
	if crlWarned(crlEnv(t, 0o644, "user nobody\ngroup nogroup\n").snapshot(t)) {
		t.Error("0644 CRL warned")
	}
	if crlWarned(crlEnv(t, 0o600, "").snapshot(t)) {
		t.Error("no user directive (root) warned")
	}
	if !crlWarned(crlEnv(t, 0o640, "user nobody\ngroup nogroup\n").snapshot(t)) {
		t.Error("0640 with a foreign group: no warning")
	}
	if crlWarned(crlEnv(t, 0o640, "user nobody\ngroup ours\n").snapshot(t)) {
		t.Error("0640 with a matching group warned")
	}
}

func cmdAt(t *testing.T, args ...string) func([]string) bool {
	return func(a []string) bool { return strings.Join(a, " ") == strings.Join(args, " ") }
}

func TestPlanRevoke_RestoresCRL(t *testing.T) {
	e := crlEnv(t, 0o600, "user nobody\ngroup nogroup\n")
	e.snapshot(t)
	p, err := e.svc.PlanRevoke("alice-phone") // connected: restarts
	if err != nil {
		t.Fatal(err)
	}
	got := kinds(p)
	if got[0] != "command:pivpn" || got[1] != "command:chown" || got[2] != "command:chmod" || got[3] != "verify:"+crlPath || got[4] != "command:systemctl" {
		t.Fatalf("order %v", got)
	}
	own := strings.Join(p.Changes[1].Args, " ")
	if own != "chown "+itoa(os.Getuid())+":"+itoa(os.Getgid())+" "+crlPath {
		t.Errorf("chown %q", own)
	}
	if strings.Join(p.Changes[2].Args, " ") != "chmod 0644 "+crlPath {
		t.Errorf("chmod %v", p.Changes[2].Args)
	}
	if !strings.Contains(p.Changes[2].Summary, "Keep the CRL readable for OpenVPN (PiVPN resets its permissions on revoke)") {
		t.Errorf("summary %q", p.Changes[2].Summary)
	}
}

func TestPlanRevoke_CRLModeRule(t *testing.T) {
	for mode, want := range map[os.FileMode]string{0o600: "0644", 0o640: "0644", 0o660: "0644", 0o755: "0644", 0o444: "0444"} {
		e := crlEnv(t, mode, "user nobody\ngroup ours\n")
		e.snapshot(t)
		p, _ := e.svc.PlanRevoke("alice-phone")
		if got := p.Changes[2].Args[1]; got != want {
			t.Errorf("mode %04o -> %s, want %s", mode, got, want)
		}
	}
}

func TestPlanRevoke_NoCRL_NoChange(t *testing.T) {
	e := newEnv(t, nil) // fixture has crl-verify but no CRL file
	e.snapshot(t)
	p, _ := e.svc.PlanRevoke("alice-phone")
	if hasCmd(p, "chmod") || hasCmd(p, "chown") {
		t.Error("CRL fix without a CRL")
	}
}

func TestValidCRLPath(t *testing.T) {
	for p, ok := range map[string]bool{"/etc/openvpn/crl.pem": true, "": false, "crl.pem": false,
		"-rf": false, "/etc/../crl.pem": false, "/etc//crl.pem": false} {
		if validCRLPath(p) != ok {
			t.Errorf("%q: want %v", p, ok)
		}
	}
}

func TestPlanRepairHooks_CRLOnly(t *testing.T) {
	e := crlEnv(t, 0o600, "user nobody\ngroup nogroup\n")
	e.snapshot(t)
	p, err := e.svc.PlanRepairHooks()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Changes) != 1 || strings.Join(p.Changes[0].Args, " ") != "chmod 0644 "+crlPath {
		t.Fatalf("plan %s", summaries(p))
	}
}

func TestPlanRepairHooks_CRLAndHooks(t *testing.T) {
	e := crlEnv(t, 0o600, "user nobody\ngroup nogroup\n")
	e.fake.Responses["iptables -w -C FORWARD -i tun0 -j LAZYPIVPN"] = absent()
	e.snapshot(t)
	p, err := e.svc.PlanRepairHooks()
	if err != nil {
		t.Fatal(err)
	}
	if k := kinds(p); k[0] != "command:chmod" || len(k) < 3 {
		t.Fatalf("plan %v", k)
	}
}
