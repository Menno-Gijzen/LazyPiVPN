package core

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/access"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/openvpn"
)

// limitsWarnPrefix starts the snapshot warnings for limits that do not match
// the current state; the TUI keys its "press F" banner on it.
const limitsWarnPrefix = "firewall limits need repair"

// verifyRevokedChange checks the result of "pivpn revoke", which exits 0 even
// when easy-rsa failed. Path is the CRL to check ("" = index only).
func (st *state) verifyRevokedChange(name string) model.Change {
	return model.Change{Kind: "verify", Args: []string{name}, Path: st.crl.path,
		Summary: "Check that the certificate of " + name + " is really revoked"}
}

// verifyRevoked fails unless every certificate of name is revoked in the
// easy-rsa index and the newest one is listed in the CRL at crlPath.
func (s *Service) verifyRevoked(name, crlPath string) error {
	certs, err := openvpn.ReadPKI(s.fsys, s.b.Paths().PKIDir, "")
	if err != nil {
		return err
	}
	serial := ""
	for _, c := range certs {
		if c.Name != name {
			continue
		}
		if !c.Revoked {
			return fmt.Errorf("pivpn reported success, but the certificate of %s is still valid; its limits were kept. PiVPN has already deleted issued/%s.crt, which a retry needs: in %s, copy certs_by_serial/%s.pem to issued/%s.crt, then run \"sudo pivpn revoke %s\" and read its output", name, name, s.b.Paths().PKIDir, c.Serial, name, name)
		}
		serial = c.Serial // the index is append-only: the last one is the newest
	}
	if serial == "" {
		return fmt.Errorf("no certificate of %s in the easy-rsa index; its limits were kept", name)
	}
	if crlPath == "" {
		return nil
	}
	n, ok := new(big.Int).SetString(serial, 16)
	if !ok {
		return fmt.Errorf("bad serial %q for %s in the easy-rsa index", serial, name)
	}
	raw, err := s.fsys.ReadFile(crlPath)
	if err != nil {
		return fmt.Errorf("check the CRL: %w", err)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return fmt.Errorf("check the CRL %s: not a PEM file", crlPath)
	}
	crl, err := x509.ParseRevocationList(blk.Bytes)
	if err != nil {
		return fmt.Errorf("check the CRL %s: %w", crlPath, err)
	}
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(n) == 0 {
			return nil
		}
	}
	return fmt.Errorf("the certificate of %s is revoked, but not in the CRL OpenVPN uses (%s), so the device can still connect; its limits were kept. Regenerate the CRL with \"easyrsa gen-crl\" and copy it there", name, crlPath)
}

// checkLimits compares the rules.v4 block with the rules the current state
// calls for. It marks limited profiles whose rules cover another VPN IP, sets
// st.limitsStale when a repair (F) would change the block, and returns
// warnings.
func (s *Service) checkLimits(st *state, addrsKnown bool) []string {
	if st.accessErr != nil {
		return nil // already reported; firewall plans refuse
	}
	sources, err := access.BlockSources(st.rulesV4, s.cfg.Chain, s.inChain())
	if err != nil {
		return nil // ParseBlock accepted the same bytes
	}
	var warns []string
	noIP := false
	for i := range st.profiles {
		p := &st.profiles[i]
		if p.Revoked || !p.Access.Limited {
			continue
		}
		if !p.VPNIP.IsValid() {
			p.LimitsOff, noIP = true, true // warned about by snapshot; F cannot fix it
			continue
		}
		if src := sources[p.Name]; !slices.Equal(src, []netip.Addr{p.VPNIP}) {
			p.LimitsOff, st.limitsStale = true, true
			warns = append(warns, fmt.Sprintf("%s: %s is NOT limited, its VPN IP is %s but the rules cover %s; press F to repair",
				limitsWarnPrefix, p.Name, p.VPNIP, joinAddrs(src)))
		}
	}
	if st.limitsStale || noIP || !addrsKnown {
		return warns
	}
	rules, err := s.rulesFor(st, st.entries())
	if err != nil {
		return warns
	}
	want, err := access.RenderBlock(s.cfg.Chain, s.inChain(), st.dev, rules, access.DockerUserFor(st.rulesV4, st.hooks.DockerUserExists))
	if err != nil {
		return warns
	}
	have, err := access.Block(st.rulesV4)
	if err != nil || (have == "" && len(rules) == 0) {
		return warns
	}
	if !sameLines(have, want) {
		st.limitsStale = true
		if d := access.BlockDev(st.rulesV4, s.cfg.Chain); d != "" && d != st.dev {
			return append(warns, fmt.Sprintf("%s: the saved rules watch interface %s, but the VPN uses %s; press F to repair", limitsWarnPrefix, d, st.dev))
		}
		warns = append(warns, limitsWarnPrefix+": the saved rules are out of date (written by an older version, or something changed); press F to update them")
	}
	return warns
}

func joinAddrs(as []netip.Addr) string {
	if len(as) == 0 {
		return "no address"
	}
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

// sameLines ignores order: targets are saved in the order they were typed but
// read back sorted.
func sameLines(a, b string) bool {
	split := func(s string) []string {
		l := strings.Split(strings.TrimSpace(strings.ReplaceAll(s, "\r", "")), "\n")
		sort.Strings(l)
		return l
	}
	return slices.Equal(split(a), split(b))
}

// ccdKeepChange puts a limited client's ccd file back right after "pivpn
// revoke", which deletes it even when the revoke failed: without its fixed IP
// the device would get an address the limits do not cover.
func (s *Service) ccdKeepChange(name string) (*model.Change, error) {
	p := s.ccdPath(name)
	raw, err := s.fsys.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read ccd for %s: %w", name, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	return &model.Change{Kind: "write", Path: p, Content: string(raw), Perm: 0o644,
		Summary: "Keep the VPN IP of " + name + " (and so its limits) until the revoke is confirmed"}, nil
}
