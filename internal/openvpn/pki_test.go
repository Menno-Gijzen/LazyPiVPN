package openvpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

// writeCert generates a throwaway self-signed cert into dir/issued/<name>.crt.
func writeCert(t *testing.T, dir, name string, notBefore time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "issued", name+".crt")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReadPKI(t *testing.T) {
	root := t.TempDir()
	pki := filepath.Join(root, "etc/pki")
	idx, err := os.ReadFile("../../testdata/pki/index.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pki, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pki, "index.txt"), idx, 0o644); err != nil {
		t.Fatal(err)
	}
	nb := time.Date(2025, 3, 3, 8, 30, 0, 0, time.UTC)
	writeCert(t, pki, "alice-phone", nb)

	certs, err := ReadPKI(sys.FS{Root: root}, "/etc/pki", "server_abc")
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 {
		t.Fatalf("got %d certs, want 2: %+v", len(certs), certs)
	}
	a, b := certs[0], certs[1]
	if a.Name != "alice-phone" || a.Revoked {
		t.Errorf("alice = %+v", a)
	}
	if !a.Expires.Equal(time.Date(2028, 3, 2, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("alice expires = %v", a.Expires)
	}
	if !a.Created.Equal(nb) {
		t.Errorf("alice created = %v, want %v", a.Created, nb)
	}
	if b.Name != "bob-laptop" || !b.Revoked || !b.RevokedAt.Equal(time.Date(2025, 11, 2, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("bob = %+v", b)
	}
	if !b.Created.IsZero() {
		t.Errorf("bob created should be zero (no cert file), got %v", b.Created)
	}
}

func TestReadPKI_MissingIndex(t *testing.T) {
	if _, err := ReadPKI(sys.FS{Root: t.TempDir()}, "/etc/pki", "server_abc"); err == nil {
		t.Error("expected error for missing index.txt")
	}
}
