// Package core is the integration layer: it merges the state files and
// command output into a Snapshot, builds change plans and applies them.
package core

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/access"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/backend"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/openvpn"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

const (
	rulesV4Path = "/etc/iptables/rules.v4"
	journalDays = "-180d"
	maxDays     = 3650
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// Snapshot is everything the UI shows, read in one pass.
type Snapshot struct {
	Server    model.ServerInfo
	Profiles  []model.Profile
	Log       []model.LogEvent
	OldestLog time.Time
	Hooks     access.Hooks
	Takeover  []access.Candidate
	Warnings  []string
	// UsedIPs are the VPN IPs a new fixed IP must not take: ccd IPs, live
	// session IPs and the server's address (what the plans check).
	UsedIPs []netip.Addr
}

// state is what plans are built from: the last successful Snapshot.
type state struct {
	profiles []model.Profile
	network  netip.Prefix
	dev      string // interface used in firewall rules
	piAddrs  []netip.Addr
	hooks    access.Hooks
	hooksErr error
	// sessionIPs are the VPN IPs of every live session in the status file
	// (also revoked or ccd-less profiles holding a pool address).
	sessionIPs []netip.Addr
	// rulesV4 is the file the access limits were read from; accessErr is set
	// when it could not be read or parsed (limits unknown: firewall plans refuse).
	rulesV4   []byte
	accessErr error
	crl       crlState
	// limitsStale: the rules.v4 block differs from what the state calls for.
	limitsStale bool
}

// Service builds plans and applies them.
type Service struct {
	cfg  config.Config
	b    backend.Backend
	fsys sys.FS
	r    sys.Runner
	now  func() time.Time
	ids  idLookup
	// disconnect drops a profile's connections (see SetDisconnector).
	disconnect Disconnector

	mu   sync.Mutex
	last *state
	// seq numbers snapshots in start order; lastSeq is the seq of last. A
	// snapshot that started before the stored one never replaces it.
	seq, lastSeq uint64

	// journal cache (guarded by jmu)
	jmu      sync.Mutex
	jEvents  []model.LogEvent
	jFetched time.Time
	jHave    bool
	jErr     error
}

// maxPassword is pivpn's limit, in bytes: what it counts depends on the locale.
const maxPassword = 1024

const journalTTL = 60 * time.Second

func New(cfg config.Config, b backend.Backend, fsys sys.FS, r sys.Runner, now func() time.Time) *Service {
	return &Service{cfg: cfg, b: b, fsys: fsys, r: r, now: now, ids: osLookup(), disconnect: openvpn.Disconnect}
}

func (s *Service) inChain() string { return s.cfg.Chain + "-IN" }

// ValidateName enforces the profile name rules. It must run before any name
// reaches pivpn or a file path.
func ValidateName(name string, existing []model.Profile) error {
	if !nameRe.MatchString(name) {
		return errors.New("name must be 1-64 characters: letters, digits, '.', '_', '@', '-', starting with a letter or digit")
	}
	for _, p := range existing {
		if strings.EqualFold(p.Name, name) {
			if p.Revoked {
				return fmt.Errorf("a profile named %q already exists (revoked); names cannot be reused", name)
			}
			return fmt.Errorf("a profile named %q already exists", name)
		}
	}
	return nil
}

// ValidatePassword checks the password of a new profile ("" = none) against
// what pivpn's prompt accepts. Its errors never contain the password.
func ValidatePassword(pw string) error {
	switch {
	case pw == "":
		return nil
	case !utf8.ValidString(pw) || strings.ContainsFunc(pw, unicode.IsControl):
		return errors.New("password cannot contain control characters, such as a tab or a new line")
	case strings.HasPrefix(pw, " ") || strings.HasSuffix(pw, " "):
		// pivpn would drop it, and the user would not know the real password
		return errors.New("password cannot start or end with a space")
	case utf8.RuneCountInString(pw) < 4 || len(pw) > maxPassword:
		return fmt.Errorf("password must be 4 to %d characters", maxPassword)
	}
	return nil
}

// firewallDev guesses the interface name from server.conf, for when no
// interface holds the server's VPN IP: `dev tun` takes the first free tunN,
// other names are used as they are.
func firewallDev(dev string) string {
	switch dev {
	case "":
		return "tun0"
	case "tun", "tap":
		return dev + "0"
	}
	return dev
}

// liveDev finds the interface that holds the server's VPN IP in the output of
// "ip -4 -o addr show" ("" = none: OpenVPN is not running).
func liveDev(ipOut []byte, network netip.Prefix) string {
	if !network.IsValid() {
		return ""
	}
	server := network.Masked().Addr().Next().String()
	for _, l := range strings.Split(string(ipOut), "\n") {
		f := strings.Fields(l) // 3: tun0 inet 10.8.0.1/24 ... or inet 10.8.0.1 peer 10.8.0.2/32
		if len(f) < 4 || f[2] != "inet" {
			continue
		}
		if a, _, _ := strings.Cut(f[3], "/"); a == server {
			dev, _, _ := strings.Cut(f[1], "@")
			return dev
		}
	}
	return ""
}

// Snapshot reads the current state. The journal is re-read at most every
// journalTTL (incrementally); use SnapshotForce to bypass that.
func (s *Service) Snapshot(ctx context.Context) (Snapshot, error) { return s.snapshot(ctx, false) }

// SnapshotForce is Snapshot but always re-reads the journal.
func (s *Service) SnapshotForce(ctx context.Context) (Snapshot, error) { return s.snapshot(ctx, true) }

// journal returns the cached events, refreshing them when stale or forced.
func (s *Service) journal(ctx context.Context, force bool) ([]model.LogEvent, error) {
	s.jmu.Lock()
	defer s.jmu.Unlock()
	now := s.now()
	if s.jHave && !force && now.Sub(s.jFetched) < journalTTL {
		return s.jEvents, s.jErr
	}
	args := []string{"-u", s.b.Paths().Unit, "-o", "short-iso", "--no-pager", "--since", journalDays}
	incremental := s.jHave && s.jErr == nil && len(s.jEvents) > 0
	if incremental {
		var newest time.Time
		for _, e := range s.jEvents {
			if e.Time.After(newest) {
				newest = e.Time
			}
		}
		args[len(args)-1] = newest.Local().Format("2006-01-02 15:04:05")
	}
	out, err := s.r.Run(ctx, "journalctl", args...)
	s.jFetched = now
	if err != nil {
		s.jErr = err
		if !incremental {
			s.jEvents, s.jHave = nil, true
		}
		return s.jEvents, err
	}
	s.jErr = nil
	fresh := openvpn.ParseJournal(out)
	if !incremental {
		s.jEvents = fresh
	} else {
		seen := map[model.LogEvent]bool{}
		for _, e := range s.jEvents {
			seen[e] = true
		}
		for _, e := range fresh {
			if !seen[e] {
				s.jEvents = append(s.jEvents, e)
				seen[e] = true
			}
		}
	}
	cut := now.AddDate(0, 0, -180)
	kept := s.jEvents[:0:0]
	for _, e := range s.jEvents {
		if !e.Time.Before(cut) {
			kept = append(kept, e)
		}
	}
	s.jEvents, s.jHave = kept, true
	return s.jEvents, nil
}

func (s *Service) snapshot(ctx context.Context, force bool) (Snapshot, error) {
	s.mu.Lock()
	s.seq++
	mySeq := s.seq
	s.mu.Unlock()
	var snap Snapshot
	warn := func(f string, a ...any) { snap.Warnings = append(snap.Warnings, fmt.Sprintf(f, a...)) }
	paths := s.b.Paths()

	confRaw, err := s.fsys.ReadFile(paths.ServerConf)
	if err != nil {
		return snap, fmt.Errorf("read server.conf: %w", err)
	}
	sc, err := openvpn.ParseServerConf(confRaw)
	if err != nil {
		return snap, fmt.Errorf("parse server.conf: %w", err)
	}
	for _, w := range confWarnings(confRaw) {
		warn("%s", w)
	}
	st := &state{network: sc.Network, dev: firewallDev(sc.Dev)}
	st.crl = s.readCRL(sc)
	if st.crl.unreadable {
		warn("%s (%s) — every client will be refused; press F to repair", crlWarnPrefix, st.crl.path)
	}
	out, err := s.r.Run(ctx, "systemctl", "is-active", paths.Unit)
	snap.Server = model.ServerInfo{
		Running: err == nil && strings.TrimSpace(string(out)) == "active",
		Backend: s.b.Name(), Network: sc.Network, Proto: sc.Proto, Port: sc.Port, Dev: sc.Dev,
	}

	certName := strings.TrimSuffix(path.Base(sc.CertPath), ".crt")
	certs, err := openvpn.ReadPKI(s.fsys, paths.PKIDir, certName)
	if err != nil {
		return snap, err
	}

	// firewall block = source of truth for Access
	rulesV4, rerr := s.fsys.ReadFile(rulesV4Path)
	var accessByName map[string]model.Access
	if rerr != nil {
		st.accessErr = fmt.Errorf("cannot read %s: %w", rulesV4Path, rerr)
		warn("cannot read %s: %v (access limits unknown)", rulesV4Path, rerr)
	} else if accessByName, err = access.ParseBlock(rulesV4, s.cfg.Chain, s.inChain()); err != nil {
		st.accessErr = fmt.Errorf("cannot parse the lazypivpn block in %s: %w", rulesV4Path, err)
		warn("cannot parse the lazypivpn block in %s: %v (access limits unknown; firewall changes are blocked until it is fixed)", rulesV4Path, err)
		accessByName = nil
	} else if err := access.CheckOutsideBlock(rulesV4, s.cfg.Chain, s.inChain()); err != nil {
		st.accessErr = err
		warn("%v: firewall changes are blocked until it is fixed (restore a backup or move the lines into the block)", err)
	}
	st.rulesV4 = rulesV4

	// profiles: PKI certs, a non-revoked entry wins over a revoked
	// duplicate, and a renewed certificate over the one it replaced
	byName := map[string]*model.Profile{}
	for _, c := range certs {
		if old, dup := byName[c.Name]; dup && !old.Revoked && (c.Revoked || !c.Expires.After(old.Expires)) {
			continue
		}
		byName[c.Name] = &model.Profile{
			Name: c.Name, Revoked: c.Revoked, RevokedAt: c.RevokedAt, Created: c.Created, Expires: c.Expires,
		}
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)

	sessions, _ := s.readStatus(&snap) // problems become warnings inside
	sessByName := map[string]model.Session{}
	for _, se := range sessions {
		sessByName[se.Name] = se
		if se.VPNIP.IsValid() {
			st.sessionIPs = append(st.sessionIPs, se.VPNIP)
		}
	}

	journal, jerr := s.journal(ctx, force)
	if jerr != nil {
		warn("journal unavailable (%v): last-seen times may be unknown or stale", jerr)
	}
	snap.Log, snap.OldestLog = append([]model.LogEvent(nil), journal...), openvpn.OldestEvent(journal)

	clients := map[string]netip.Addr{}
	for _, n := range names {
		p := byName[n]
		if nameRe.MatchString(n) {
			if paths.CCDDir != "" {
				if b, err := s.fsys.ReadFile(path.Join(paths.CCDDir, n)); err == nil {
					p.VPNIP = openvpn.ParseCCD(b).VPNIP
				}
			}
			if _, err := s.fsys.Stat(s.b.OvpnPath(n)); err == nil {
				p.OvpnPath = s.b.OvpnPath(n)
			}
		} else {
			warn("certificate name %q is not a valid profile name; it cannot be managed", n)
		}
		if a, ok := accessByName[n]; ok && !p.Revoked {
			p.Access = a
			if a.Limited && !p.VPNIP.IsValid() {
				warn("%s has limited access but no fixed VPN IP in its ccd file", n)
			}
		}
		if se, ok := sessByName[n]; ok && !p.Revoked {
			se := se
			p.Session = &se
		}
		p.LastSeen, p.LastSeenKnown = openvpn.LastSeen(journal, n)
		if !p.Revoked && p.VPNIP.IsValid() && nameRe.MatchString(n) {
			clients[n] = p.VPNIP
		}
		snap.Profiles = append(snap.Profiles, *p)
	}
	for n := range accessByName {
		if p, ok := byName[n]; !ok || p.Revoked {
			warn("the firewall block has rules for %q, which is not an active profile (removed on the next firewall change)", n)
		}
	}
	st.profiles = append([]model.Profile(nil), snap.Profiles...)
	snap.UsedIPs = st.usedIPs()

	// Pi addresses (targets on these go to the input chain)
	addrsKnown := false
	if d := access.BlockDev(rulesV4, s.cfg.Chain); d != "" {
		st.dev = d // better than a guess while OpenVPN is stopped
	}
	if ipOut, err := s.r.Run(ctx, "ip", "-4", "-o", "addr", "show"); err != nil {
		warn("cannot list the Pi's addresses (%v): targets on the Pi may be filed wrongly", err)
	} else {
		st.piAddrs = parseAddrs(ipOut)
		addrsKnown = len(st.piAddrs) > 0
		if d := liveDev(ipOut, sc.Network); d != "" {
			st.dev = d
		}
	}
	st.hooks, st.hooksErr = access.HookState(ctx, s.r, s.cfg.Chain, s.inChain(), st.dev)
	snap.Warnings = append(snap.Warnings, s.checkLimits(st, addrsKnown)...) // needs st.hooks
	snap.Profiles = append([]model.Profile(nil), st.profiles...)            // with LimitsOff

	// hooks
	if st.hooksErr != nil {
		warn("cannot check the firewall hooks: %v", st.hooksErr)
	} else if err := access.CheckHookOrder(ctx, s.r, &st.hooks, s.cfg.Chain, s.inChain(), st.dev, sc.Network); err != nil {
		warn("cannot check the order of the firewall hooks: %v", err)
	}
	snap.Hooks = st.hooks
	if st.hooksErr == nil && anyLimited(snap.Profiles) {
		if m := missingHooks(st.hooks); len(m) > 0 {
			warn("firewall hooks missing (%s): limits may not be enforced, re-apply the firewall", strings.Join(m, ", "))
		}
		if l := lateHooks(st.hooks); len(l) > 0 {
			warn("%s: another rule in %s can accept VPN traffic before the limits; press F to put the limits first", limitsWarnPrefix, strings.Join(l, " and "))
		}
	}

	// takeover candidates
	if rerr == nil {
		snap.Takeover = access.Detect(rulesV4, s.cfg.Chain, st.dev, clients)
	}

	s.mu.Lock()
	if mySeq > s.lastSeq { // an older snapshot finishing late must not win
		s.last, s.lastSeq = st, mySeq
	}
	s.mu.Unlock()
	return snap, nil
}

func anyLimited(ps []model.Profile) bool {
	for _, p := range ps {
		if !p.Revoked && p.Access.Limited {
			return true
		}
	}
	return false
}

func missingHooks(h access.Hooks) []string {
	var m []string
	if !h.Forward {
		m = append(m, "FORWARD")
	}
	if h.DockerUserExists && !h.DockerUser {
		m = append(m, "DOCKER-USER")
	}
	if !h.Input {
		m = append(m, "INPUT")
	}
	return m
}

// lateHooks are the chains where another rule accepts VPN traffic before ours.
func lateHooks(h access.Hooks) []string {
	var l []string
	if h.ForwardLate {
		l = append(l, "FORWARD")
	}
	if h.InputLate {
		l = append(l, "INPUT")
	}
	return l
}

// readStatus parses the status file row by row so one bad CLIENT_LIST row
// costs a warning, not the whole list. A missing file is a warning too.
func (s *Service) readStatus(snap *Snapshot) ([]model.Session, error) {
	p := s.b.Paths().StatusFile
	b, err := s.fsys.ReadFile(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("status file %s not found (server stopped?): no live sessions", p))
		} else {
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("cannot read status file %s: %v", p, err))
		}
		return nil, err
	}
	var header string
	var rows []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimRight(l, "\r")
		switch {
		case strings.HasPrefix(l, "HEADER\tCLIENT_LIST"):
			header = l
		case strings.HasPrefix(l, "CLIENT_LIST\t"):
			rows = append(rows, l)
		}
	}
	var out []model.Session
	if header == "" && len(rows) > 0 {
		snap.Warnings = append(snap.Warnings, "status file has client rows but no CLIENT_LIST header: sessions ignored")
		return nil, nil
	}
	for _, r := range rows {
		ss, err := openvpn.ParseStatusV3([]byte(header + "\n" + r))
		if err != nil {
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("status file: skipped a bad client row (%v)", err))
			continue
		}
		out = append(out, ss...)
	}
	return out, nil
}

// confWarnings flags server.conf settings that undermine the firewall limits.
func confWarnings(conf []byte) []string {
	var out []string
	var c2c, v6 bool
	sc := bufio.NewScanner(bytes.NewReader(conf))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], ";") {
			continue
		}
		switch f[0] {
		case "client-to-client":
			c2c = true
		case "server-ipv6", "ifconfig-ipv6":
			v6 = true
		}
	}
	if c2c {
		out = append(out, "server.conf has client-to-client: VPN clients can reach each other without passing iptables, so limits do not apply between clients")
	}
	if v6 {
		out = append(out, "IPv6 is enabled for the VPN: lazypivpn only filters IPv4, IPv6 traffic of limited clients is unfiltered")
	}
	return out
}

func parseAddrs(b []byte) []netip.Addr {
	var out []netip.Addr
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		for i := 0; i+1 < len(f); i++ {
			if f[i] != "inet" {
				continue
			}
			if pf, err := netip.ParsePrefix(f[i+1]); err == nil {
				out = append(out, pf.Addr())
			}
			break
		}
	}
	return out
}
