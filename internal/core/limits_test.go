package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

const (
	guestCCD  = "/etc/openvpn/ccd/guest-tablet"
	indexPath = "/etc/openvpn/easy-rsa/pki/index.txt"
)

// pivpnRunner is the fake runner with the side effects of "pivpn revoke",
// which exits 0 whether or not easy-rsa succeeded.
type pivpnRunner struct {
	*sys.FakeRunner
	onRevoke func()
}

func (r pivpnRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "pivpn" && args[0] == "revoke" {
		r.onRevoke()
	}
	return r.FakeRunner.Run(ctx, name, args...)
}

// revokeGuest plans and applies a revoke of guest-tablet. Like PiVPN it always
// deletes the ccd file; the index changes only when easyrsaOK.
func revokeGuest(t *testing.T, e *env, easyrsaOK bool) (model.Plan, error) {
	t.Helper()
	e.snapshot(t)
	p, err := e.svc.PlanRevoke("guest-tablet")
	if err != nil {
		t.Fatal(err)
	}
	allowCommands(e, p)
	e.svc.r = pivpnRunner{e.fake, func() {
		if err := e.fsys.Remove(guestCCD); err != nil {
			t.Error(err)
		}
		if easyrsaOK {
			idx := strings.Replace(e.read(t, indexPath), "V\t290301120000Z\t\t0A1B2F", "R\t290301120000Z\t261230203000Z\t0A1B2F", 1)
			if err := e.fsys.WriteFile(indexPath, []byte(idx), 0o600); err != nil {
				t.Error(err)
			}
		}
	}}
	_, err = e.svc.Apply(context.Background(), p)
	return p, err
}

func assertStillLimited(t *testing.T, e *env, ccd, rules string) {
	t.Helper()
	if got := e.read(t, guestCCD); got != ccd {
		t.Errorf("ccd not kept:\n%s", got)
	}
	if e.read(t, rulesV4Path) != rules {
		t.Error("rules.v4 changed")
	}
	for _, c := range e.fake.Calls {
		if c[0] == "iptables-restore" || c[0] == "systemctl" && c[1] == "restart" {
			t.Errorf("ran %v after a failed revoke", c)
		}
	}
}

func TestRevoke_PivpnExitsZeroWithoutRevoking(t *testing.T) {
	e := newEnv(t, nil)
	ccd, rules := e.read(t, guestCCD), e.read(t, rulesV4Path)
	_, err := revokeGuest(t, e, false)
	if err == nil || !strings.Contains(err.Error(), "still valid") {
		t.Fatalf("failed revoke reported as %v", err)
	}
	assertStillLimited(t, e, ccd, rules)
}

func TestRevoke_Succeeds(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := revokeGuest(t, e, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.fsys.Stat(guestCCD); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ccd left behind: %v", err)
	}
	if strings.Contains(e.read(t, rulesV4Path), "guest-tablet") {
		t.Error("rules left behind")
	}
}

func writeCRL(t *testing.T, e *env, serials ...int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "ca"}, KeyUsage: x509.KeyUsageCRLSign, SubjectKeyId: []byte{1}}
	l := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: testNow, NextUpdate: testNow.Add(time.Hour)}
	for _, s := range serials {
		l.RevokedCertificateEntries = append(l.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: testNow})
	}
	der, err := x509.CreateRevocationList(rand.Reader, l, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.fsys.WriteFile(crlPath, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The index can say revoked while OpenVPN's CRL was never regenerated.
func TestRevoke_ChecksCRL(t *testing.T) {
	e := newEnv(t, nil)
	writeCRL(t, e, 0x0A1B2D) // only the older revocation
	ccd, rules := e.read(t, guestCCD), e.read(t, rulesV4Path)
	if _, err := revokeGuest(t, e, true); err == nil || !strings.Contains(err.Error(), "CRL") {
		t.Fatalf("stale CRL reported as %v", err)
	}
	assertStillLimited(t, e, ccd, rules)

	e = newEnv(t, nil)
	writeCRL(t, e, 0x0A1B2D, 0x0A1B2F)
	if _, err := revokeGuest(t, e, true); err != nil {
		t.Fatal(err)
	}
}

func repairWarnings(s Snapshot) []string {
	var out []string
	for _, w := range s.Warnings {
		if strings.HasPrefix(w, "firewall limits need repair") {
			out = append(out, w)
		}
	}
	return out
}

func setGuestCCD(t *testing.T, e *env, ip string) {
	t.Helper()
	if err := e.fsys.WriteFile(guestCCD, []byte("ifconfig-push "+ip+" 255.255.255.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLimits_CurrentRulesNoWarning(t *testing.T) {
	if w := repairWarnings(newEnv(t, nil).snapshot(t)); len(w) != 0 {
		t.Fatalf("%q", w)
	}
}

func TestLimits_OtherVPNIPWarnsAndRepairs(t *testing.T) {
	e := newEnv(t, nil)
	setGuestCCD(t, e, "10.8.0.9")
	w := repairWarnings(e.snapshot(t))
	if len(w) != 1 || !strings.Contains(w[0], "guest-tablet") || !strings.Contains(w[0], "10.8.0.6") || !strings.Contains(w[0], "10.8.0.9") {
		t.Fatalf("warnings %q", w)
	}
	p, err := e.svc.PlanRepairHooks()
	if err != nil {
		t.Fatal(err)
	}
	if hasCmd(p, "systemctl") {
		t.Error("restart although guest-tablet is not connected")
	}
	allowCommands(e, p)
	if _, err := e.svc.Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if r := e.read(t, rulesV4Path); strings.Contains(r, "10.8.0.6/32") || !strings.Contains(r, "-s 10.8.0.9/32 -m comment --comment \"lazypivpn:guest-tablet\" -j DROP") {
		t.Errorf("rules after repair:\n%s", r)
	}
	if w := repairWarnings(e.snapshot(t)); len(w) != 0 {
		t.Errorf("still warns: %q", w)
	}
}

// A connected device keeps its old address until it reconnects: the repair
// must restart OpenVPN or the session would lose its limits.
func TestLimits_RepairRestartsForOldSession(t *testing.T) {
	e := newEnv(t, nil)
	setGuestCCD(t, e, "10.8.0.9")
	const status = "/var/log/openvpn-status.log"
	s := strings.Replace(e.read(t, status), "CLIENT_LIST\tbob-laptop\t198.51.100.9:40022\t10.8.0.3", "CLIENT_LIST\tguest-tablet\t198.51.100.9:40022\t10.8.0.6", 1)
	if err := e.fsys.WriteFile(status, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	e.snapshot(t)
	p, err := e.svc.PlanRepairHooks()
	if err != nil {
		t.Fatal(err)
	}
	if k := kinds(p); k[len(k)-1] != "command:systemctl" {
		t.Fatalf("no restart last: %v", k)
	}
}

// Rules written by v0.1.1 let open connections through: offer the update.
func TestLimits_OldRuleFormatWarnsAndRepairs(t *testing.T) {
	e := newEnv(t, nil)
	old := strings.ReplaceAll(e.read(t, rulesV4Path), " --ctdir REPLY", "")
	if err := e.fsys.WriteFile(rulesV4Path, []byte(old), 0o640); err != nil {
		t.Fatal(err)
	}
	if w := repairWarnings(e.snapshot(t)); len(w) != 1 {
		t.Fatalf("warnings %q", w)
	}
	p, err := e.svc.PlanRepairHooks()
	if err != nil {
		t.Fatal(err)
	}
	allowCommands(e, p)
	if _, err := e.svc.Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(e.read(t, rulesV4Path), "--ctdir REPLY"); n != 2 {
		t.Errorf("%d reply-only rules, want 2", n)
	}
}

// The order targets were typed in is not a difference.
func TestLimits_TargetOrderIsNoDifference(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	p, err := e.svc.PlanEditAccess("guest-tablet", model.Access{Limited: true, Targets: []model.Target{
		tgt("192.0.2.30", "tcp", 443, 80), tgt("192.0.2.10", "udp", 53), tgt("192.0.2.20", "")}})
	if err != nil {
		t.Fatal(err)
	}
	allowCommands(e, p)
	if _, err := e.svc.Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if w := repairWarnings(e.snapshot(t)); len(w) != 0 {
		t.Fatalf("%q", w)
	}
}

// Without the Pi's addresses the expected rules are unknown: no false alarm.
func TestLimits_NoAddrsNoWarning(t *testing.T) {
	e := newEnv(t, func(_ string, r map[string]sys.FakeResp) { r["ip -4 -o addr show"] = absent() })
	if w := repairWarnings(e.snapshot(t)); len(w) != 0 {
		t.Fatalf("%q", w)
	}
}

func TestLimits_SecondIfconfigPushWarns(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.fsys.WriteFile(guestCCD, []byte(e.read(t, guestCCD)+"ifconfig-push 10.8.0.9 255.255.255.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if w := repairWarnings(e.snapshot(t)); len(w) != 1 || !strings.Contains(w[0], "guest-tablet is NOT limited") {
		t.Fatalf("%q", w)
	}
}
