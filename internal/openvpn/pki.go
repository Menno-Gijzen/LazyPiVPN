package openvpn

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

// Cert is one client certificate known to the easy-rsa PKI.
type Cert struct {
	Name                        string
	Serial                      string // hex, as in index.txt
	Revoked                     bool
	RevokedAt, Expires, Created time.Time
}

// ReadPKI reads pkiDir/index.txt and returns the client certificates,
// excluding the server's own certificate (serverCertName).
func ReadPKI(fsys sys.FS, pkiDir, serverCertName string) ([]Cert, error) {
	b, err := fsys.ReadFile(path.Join(pkiDir, "index.txt"))
	if err != nil {
		return nil, fmt.Errorf("read pki index: %w", err)
	}
	var out []Cert
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 6 {
			return nil, fmt.Errorf("pki index: malformed line %q", line)
		}
		name := cnFromSubject(f[5])
		if name == "" || name == serverCertName {
			continue
		}
		c := Cert{Name: name, Serial: f[3], Revoked: f[0] == "R"}
		if c.Expires, err = parseIndexTime(f[1]); err != nil {
			return nil, fmt.Errorf("pki index %s: expiry: %w", name, err)
		}
		if c.Revoked {
			// field 3 may carry ",reason" after the timestamp
			ts, _, _ := strings.Cut(f[2], ",")
			if c.RevokedAt, err = parseIndexTime(ts); err != nil {
				return nil, fmt.Errorf("pki index %s: revocation: %w", name, err)
			}
		}
		c.Created = certNotBefore(fsys, path.Join(pkiDir, "issued", name+".crt"))
		out = append(out, c)
	}
	return out, nil
}

func cnFromSubject(s string) string {
	for _, part := range strings.Split(s, "/") {
		if v, ok := strings.CutPrefix(part, "CN="); ok {
			return v
		}
	}
	return ""
}

func parseIndexTime(s string) (time.Time, error) {
	return time.ParseInLocation("060102150405Z", s, time.UTC)
}

// certNotBefore returns the cert's NotBefore, or zero if unreadable/missing.
func certNotBefore(fsys sys.FS, p string) time.Time {
	b, err := fsys.ReadFile(p)
	if err != nil {
		return time.Time{}
	}
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return time.Time{}
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return time.Time{}
		}
		return c.NotBefore.UTC()
	}
}
