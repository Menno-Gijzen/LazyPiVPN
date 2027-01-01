package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"path"
	"sort"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/access"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/openvpn"
)

// entry is one limited client in the regenerated firewall.
type entry struct {
	ip  netip.Addr
	acc model.Access
}

// snapshotState returns a copy of the last snapshot's state.
func (s *Service) snapshotState() (*state, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		return nil, errors.New("no snapshot yet: refresh first")
	}
	c := *s.last
	c.profiles = append([]model.Profile(nil), s.last.profiles...)
	return &c, nil
}

func (st *state) find(name string) (model.Profile, bool) {
	for _, p := range st.profiles {
		if p.Name == name {
			return p, true
		}
	}
	return model.Profile{}, false
}

// activeProfile finds a non-revoked profile whose name is safe to use in
// paths and commands.
func (st *state) activeProfile(name string) (model.Profile, error) {
	if !nameRe.MatchString(name) {
		return model.Profile{}, fmt.Errorf("invalid profile name %q", name)
	}
	p, ok := st.find(name)
	switch {
	case !ok:
		return p, fmt.Errorf("no profile named %q", name)
	case p.Revoked:
		return p, fmt.Errorf("profile %q is revoked", name)
	}
	return p, nil
}

// entries lists the limited clients of the current state.
func (st *state) entries() map[string]entry {
	m := map[string]entry{}
	for _, p := range st.profiles {
		if !p.Revoked && p.Access.Limited {
			m[p.Name] = entry{ip: p.VPNIP, acc: p.Access}
		}
	}
	return m
}

type firewall struct {
	live, hooks []model.Change
	persist     access.Persist
	block       string // the rules.v4 block
}

// around assembles a firewall plan in the ruled order: rules.v4 backup and
// iptables-restore --test first (nothing live changes if the new file is
// rejected), then the live load and the hooks, then mid (pivpn, ccd writes,
// takeover removals), then the rules.v4 write.
func (fw firewall) around(mid ...model.Change) []model.Change {
	out := fw.persist.Prep()
	out = append(out, fw.live...)
	out = append(out, fw.hooks...)
	out = append(out, mid...)
	return append(out, fw.persist.Write)
}

// accessRefusal is why firewall plans are refused while the rules.v4 block
// cannot be trusted (nil = fine).
func accessRefusal(st *state) error {
	switch {
	case st.accessErr == nil:
		return nil
	case errors.Is(st.accessErr, access.ErrOutsideBlock):
		return st.accessErr
	}
	return fmt.Errorf("firewall block unreadable (%v): fix %s first", st.accessErr, rulesV4Path)
}

// rulesFor renders the rules of all limited clients, sorted by name.
func (s *Service) rulesFor(st *state, entries map[string]entry) ([]access.Rule, error) {
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	var rules []access.Rule
	for _, n := range names {
		rs, err := access.RulesFor(s.cfg.Chain, s.inChain(), n, entries[n].ip, entries[n].acc, st.piAddrs)
		if err != nil {
			return nil, fmt.Errorf("rules for %s: %w", n, err)
		}
		rules = append(rules, rs...)
	}
	return rules, nil
}

// firewallPlan regenerates the whole firewall (every client's rules) from
// entries: live restore, missing hooks, rules.v4 block. Hooks are included
// only if withHooks.
func (s *Service) firewallPlan(st *state, entries map[string]entry, withHooks bool) (firewall, error) {
	var fw firewall
	if err := accessRefusal(st); err != nil {
		return fw, err
	}
	if st.hooksErr != nil {
		return fw, fmt.Errorf("firewall state unknown (%v): refresh and retry", st.hooksErr)
	}
	rules, err := s.rulesFor(st, entries)
	if err != nil {
		return fw, err
	}
	if fw.live, err = access.LivePlan(s.cfg.Chain, s.inChain(), rules); err != nil {
		return fw, err
	}
	if withHooks {
		if fw.hooks, err = access.HookPlan(st.hooks, s.cfg.Chain, s.inChain(), st.dev); err != nil {
			return fw, err
		}
	}
	// The limits above were read from st.rulesV4; PersistPlan reads the file
	// again, so make sure both saw the same bytes.
	old, err := s.fsys.ReadFile(rulesV4Path)
	if err != nil {
		return fw, fmt.Errorf("read %s: %w", rulesV4Path, err)
	}
	if !bytes.Equal(old, st.rulesV4) {
		return fw, fmt.Errorf("%s changed since the last refresh; refresh and retry", rulesV4Path)
	}
	block, err := access.RenderBlock(s.cfg.Chain, s.inChain(), st.dev, rules, access.DockerUserFor(st.rulesV4, st.hooks.DockerUserExists))
	if err != nil {
		return fw, err
	}
	fw.block = block
	fw.persist, err = access.PersistPlan(s.fsys, rulesV4Path, block, s.cfg.BackupDir, s.now())
	return fw, err
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// newPlan assembles a plan and its guards: rules.v4 as the snapshot saw it
// (for plans that touch the firewall) and every ccd file and Pi-hole names file
// the plan writes or deletes, as read now.
func (s *Service) newPlan(st *state, title string, changes []model.Change, firewall bool) (model.Plan, error) {
	p := model.Plan{Title: title, Changes: changes}
	if firewall {
		p.Guards = append(p.Guards, model.FileGuard{Path: rulesV4Path, SHA256: sum(st.rulesV4)})
	}
	seen := map[string]bool{}
	for _, c := range changes {
		if (c.Kind != "write" && c.Kind != "delete") || (path.Dir(c.Path) != s.b.Paths().CCDDir && c.Path != s.b.ClientNamesPath()) || seen[c.Path] {
			continue
		}
		seen[c.Path] = true
		b, err := s.fsys.ReadFile(c.Path)
		switch {
		case err == nil:
			p.Guards = append(p.Guards, model.FileGuard{Path: c.Path, SHA256: sum(b)})
		case errors.Is(err, fs.ErrNotExist):
			p.Guards = append(p.Guards, model.FileGuard{Path: c.Path, Absent: true})
		default:
			return model.Plan{}, fmt.Errorf("read %s: %w", c.Path, err)
		}
	}
	return p, nil
}

// restartChange restarts the OpenVPN service; why completes "Restart <unit> ...".
func (s *Service) restartChange(why string) model.Change {
	unit := s.b.Paths().Unit
	return model.Change{Kind: "command", Args: []string{"systemctl", "restart", unit},
		Summary: "Restart " + unit + " " + why + " (all clients reconnect briefly)"}
}

// usedIPs are the VPN IPs a new fixed IP must not take: every ccd IP, every
// live session's IP (dynamic pool addresses included, revoked profiles too)
// and the server's own address.
func (st *state) usedIPs() []netip.Addr {
	var used []netip.Addr
	for _, p := range st.profiles {
		if p.VPNIP.IsValid() {
			used = append(used, p.VPNIP)
		}
	}
	used = append(used, st.sessionIPs...)
	if st.network.IsValid() {
		used = append(used, st.network.Masked().Addr().Next())
	}
	return used
}

func (s *Service) ccdPath(name string) string { return path.Join(s.b.Paths().CCDDir, name) }

func maskString(bits int) string { return net.IP(net.CIDRMask(bits, 32)).String() }

// distinctIPs returns each target IP once, in numeric order.
func distinctIPs(ts []model.Target) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var ips []netip.Addr
	for _, t := range ts {
		if !seen[t.IP] {
			seen[t.IP] = true
			ips = append(ips, t.IP)
		}
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Less(ips[j]) })
	return ips
}

func checkDays(days int) error {
	if days < 1 || days > maxDays {
		return fmt.Errorf("days must be between 1 and %d", maxDays)
	}
	return nil
}

func (s *Service) addChange(name string, days int, password string) model.Change {
	with := ""
	if password != "" {
		with = ", with a password"
	}
	return model.Change{Kind: "command", Args: s.b.AddCommand(name, days, password != ""), Password: model.Secret(password),
		Summary: fmt.Sprintf("Create profile %s (valid %d days%s) with pivpn", name, days, with)}
}

// PlanAdd adds a full-access profile; an empty password means none.
func (s *Service) PlanAdd(name string, days int, password string) (model.Plan, error) {
	st, err := s.snapshotState()
	if err != nil {
		return model.Plan{}, err
	}
	if err := ValidateName(name, st.profiles); err != nil {
		return model.Plan{}, err
	}
	if err := checkDays(days); err != nil {
		return model.Plan{}, err
	}
	if err := ValidatePassword(password); err != nil {
		return model.Plan{}, err
	}
	return model.Plan{Title: "Add profile " + name, Changes: []model.Change{s.addChange(name, days, password)}}, nil // nothing to guard
}

func (s *Service) PlanAddLimited(name string, days int, password string, ip netip.Addr, targets []model.Target) (model.Plan, error) {
	st, err := s.snapshotState()
	if err != nil {
		return model.Plan{}, err
	}
	if err := ValidateName(name, st.profiles); err != nil {
		return model.Plan{}, err
	}
	if err := checkDays(days); err != nil {
		return model.Plan{}, err
	}
	if err := ValidatePassword(password); err != nil {
		return model.Plan{}, err
	}
	if len(targets) == 0 {
		return model.Plan{}, errors.New("a limited profile needs at least one target")
	}
	for _, t := range targets {
		if err := access.ValidateTarget(t); err != nil {
			return model.Plan{}, fmt.Errorf("target %s: %w", t.IP, err)
		}
	}
	vip, err := access.AllocIP(st.network, st.usedIPs(), ip)
	if err != nil {
		return model.Plan{}, err
	}
	a := model.Access{Limited: true, Targets: targets}
	entries := st.entries()
	entries[name] = entry{ip: vip, acc: a}
	fw, err := s.firewallPlan(st, entries, true)
	if err != nil {
		return model.Plan{}, err
	}
	ccd := openvpn.CCD{VPNIP: vip, Mask: maskString(st.network.Bits()), SplitTunnel: true, Routes: distinctIPs(targets)}
	// The limits go live before the profile exists: rules for an IP nobody
	// holds are harmless. pivpn gives the profile an address of its own, which
	// the limits do not cover until the ccd write: if the plan stops in between,
	// the profile has full access. Apply's error says so (AddsLimited).
	changes := fw.around(
		s.addChange(name, days, password),
		model.Change{Kind: "write", Path: s.ccdPath(name), Content: string(ccd.Render()), Perm: 0o644,
			Summary: fmt.Sprintf("Set VPN IP %s and split tunnel to the allowed targets in %s", vip, s.ccdPath(name))},
	)
	names, err := s.nameChanges(name, vip, true)
	if err != nil {
		return model.Plan{}, err
	}
	plan, err := s.newPlan(st, "Add limited profile "+name, append(changes, names...), true)
	plan.AddsLimited = name
	return plan, err
}

func (s *Service) PlanEditAccess(name string, a model.Access) (model.Plan, error) {
	st, err := s.snapshotState()
	if err != nil {
		return model.Plan{}, err
	}
	p, err := st.activeProfile(name)
	if err != nil {
		return model.Plan{}, err
	}
	if !a.Limited && !p.Access.Limited {
		return model.Plan{}, fmt.Errorf("%s already has full access", name)
	}
	var cc openvpn.CCD
	raw, rerr := s.fsys.ReadFile(s.ccdPath(name))
	switch {
	case rerr == nil:
		cc = openvpn.ParseCCD(raw)
	case !errors.Is(rerr, fs.ErrNotExist):
		return model.Plan{}, fmt.Errorf("read ccd for %s: %w", name, rerr)
	}
	entries := st.entries()
	var changes, tail []model.Change
	if a.Limited {
		if len(a.Targets) == 0 {
			return model.Plan{}, errors.New("limited access needs at least one target")
		}
		for _, t := range a.Targets {
			if err := access.ValidateTarget(t); err != nil {
				return model.Plan{}, fmt.Errorf("target %s: %w", t.IP, err)
			}
		}
		vip := cc.VPNIP
		if !vip.IsValid() {
			if vip, err = access.AllocIP(st.network, st.usedIPs(), netip.Addr{}); err != nil {
				return model.Plan{}, err
			}
			cc.VPNIP, cc.Mask = vip, maskString(st.network.Bits())
		}
		if p.Session != nil && p.Session.VPNIP != vip {
			// The device holds another address now, so the new rules would
			// miss it: restart so it reconnects on its fixed IP.
			tail = append(tail, s.restartChange(fmt.Sprintf("so %s reconnects on its fixed VPN IP %s", name, vip)))
		}
		cc.SplitTunnel, cc.Routes = true, distinctIPs(a.Targets)
		entries[name] = entry{ip: vip, acc: a}
		changes = append(changes, model.Change{Kind: "write", Path: s.ccdPath(name), Content: string(cc.Render()), Perm: 0o644,
			Summary: "Set split tunnel to the allowed targets in " + s.ccdPath(name)})
	} else {
		delete(entries, name)
		if rerr == nil {
			cc.SplitTunnel, cc.Routes = false, nil
			changes = append(changes, model.Change{Kind: "write", Path: s.ccdPath(name), Content: string(cc.Render()), Perm: 0o644,
				Summary: "Remove the split-tunnel lines from " + s.ccdPath(name)})
		}
	}
	fw, err := s.firewallPlan(st, entries, a.Limited)
	if err != nil {
		return model.Plan{}, err
	}
	if cc.VPNIP.IsValid() {
		names, err := s.nameChanges(name, cc.VPNIP, false)
		if err != nil {
			return model.Plan{}, err
		}
		tail = append(tail, names...)
	}
	return s.newPlan(st, "Change access of "+name, append(fw.around(changes...), tail...), true)
}

func (s *Service) PlanRevoke(name string) (model.Plan, error) {
	st, err := s.snapshotState()
	if err != nil {
		return model.Plan{}, err
	}
	p, err := st.activeProfile(name)
	if err != nil {
		return model.Plan{}, err
	}
	changes := []model.Change{{Kind: "command", Args: s.b.RevokeCommand(name), Summary: "Revoke profile " + name + " with pivpn"}}
	// pivpn copies a root:root 0600 CRL over the readable one: put it right
	// back before anything (the restart!) makes OpenVPN re-read it.
	changes = append(changes, st.crl.fixChanges(true)...)
	if p.Access.Limited {
		keep, err := s.ccdKeepChange(name)
		if err != nil {
			return model.Plan{}, err
		}
		if keep != nil {
			changes = append(changes, *keep)
		}
	}
	// pivpn exits 0 even when easy-rsa failed: nothing below may run then.
	changes = append(changes, st.verifyRevokedChange(name))
	if p.Session != nil || p.Access.Limited {
		// The CRL is only checked on new TLS handshakes: restart so the revoked,
		// still-connected device is dropped (and its rules can go). A limited
		// profile always restarts: it may have connected after the last
		// refresh, and its limits are removed below.
		changes = append(changes, s.restartChange("so the revoked device is disconnected"))
	}
	if _, err := s.fsys.Stat(s.ccdPath(name)); err == nil {
		changes = append(changes, model.Change{Kind: "delete", Path: s.ccdPath(name), Summary: "Delete " + s.ccdPath(name)})
	}
	if p.Access.Limited {
		entries := st.entries()
		delete(entries, name)
		fw, err := s.firewallPlan(st, entries, false)
		if err != nil {
			return model.Plan{}, err
		}
		// exception to the usual order: the limits go only after the session is gone
		changes = append(changes, fw.around()...)
	}
	if p.OvpnPath != "" {
		changes = append(changes, model.Change{Kind: "delete", Path: p.OvpnPath, Summary: "Delete " + p.OvpnPath})
	}
	// pivpn only removes the name when it is listed with the current VPN IP
	names, err := s.nameChanges(name, netip.Addr{}, false)
	if err != nil {
		return model.Plan{}, err
	}
	changes = append(changes, names...)
	return s.newPlan(st, "Revoke profile "+name, changes, p.Access.Limited)
}

func (s *Service) PlanRemoveOvpn(name string) (model.Plan, error) {
	st, err := s.snapshotState()
	if err != nil {
		return model.Plan{}, err
	}
	if !nameRe.MatchString(name) {
		return model.Plan{}, fmt.Errorf("invalid profile name %q", name)
	}
	p, ok := st.find(name)
	if !ok {
		return model.Plan{}, fmt.Errorf("no profile named %q", name)
	}
	if p.OvpnPath == "" {
		return model.Plan{}, fmt.Errorf("%s has no .ovpn file on this machine", name)
	}
	return model.Plan{Title: "Remove .ovpn of " + name, Changes: []model.Change{
		{Kind: "delete", Path: p.OvpnPath, Summary: "Delete " + p.OvpnPath}}}, nil
}

func hooksFine(h access.Hooks) bool { return len(missingHooks(h))+len(lateHooks(h)) == 0 }

// PlanRepairHooks re-loads the tool's chains, re-inserts missing jumps (after a
// reboot or a Docker restart) and moves bypassed ones back to the top. Limits that no longer match the
// clients' VPN IPs are regenerated and saved too.
func (s *Service) PlanRepairHooks() (model.Plan, error) {
	st, err := s.snapshotState()
	if err != nil {
		return model.Plan{}, err
	}
	crl := st.crl.fixChanges(false)
	if !st.crl.unreadable {
		crl = nil
	}
	if len(crl) > 0 && (st.hooksErr != nil || accessRefusal(st) != nil || (hooksFine(st.hooks) && !st.limitsStale)) {
		// only the CRL needs repair (or the firewall state is unusable)
		return model.Plan{Title: "Repair OpenVPN CRL", Changes: crl}, nil
	}
	if st.hooksErr != nil {
		return model.Plan{}, fmt.Errorf("firewall state unknown (%v): refresh and retry", st.hooksErr)
	}
	if err := accessRefusal(st); err != nil {
		return model.Plan{}, err
	}
	if hooksFine(st.hooks) && !st.limitsStale {
		return model.Plan{}, errors.New("all firewall hooks are present")
	}
	fw, err := s.firewallPlan(st, st.entries(), true)
	if err != nil {
		return model.Plan{}, err
	}
	if st.limitsStale {
		changes := append(crl, fw.around()...)
		for _, p := range st.profiles {
			if p.LimitsOff && p.Session != nil && p.Session.VPNIP != p.VPNIP {
				changes = append(changes, s.restartChange("so "+p.Name+" reconnects on its fixed VPN IP "+p.VPNIP.String()))
				break // one restart reconnects everybody
			}
		}
		return s.newPlan(st, "Repair firewall limits", changes, true)
	}
	// no rules.v4 change: the persisted block is already what we load
	changes := append(crl, append(fw.live, fw.hooks...)...)
	return s.newPlan(st, "Re-apply firewall", changes, true)
}

// PlanTakeover converts a client's hand-written rules into lazypivpn access.
// Order: ccd backup, rules.v4 backup, --test of the new rules.v4, live load
// of ALL clients' rules (incl. the converted one), missing hooks, removal of
// the old rules, ccd write, rules.v4 write. The new limits are live before
// the old rules go.
func (s *Service) PlanTakeover(c access.Candidate) (model.Plan, error) {
	st, err := s.snapshotState()
	if err != nil {
		return model.Plan{}, err
	}
	p, err := st.activeProfile(c.Name)
	if err != nil {
		return model.Plan{}, err
	}
	if !p.VPNIP.IsValid() || p.VPNIP != c.VPNIP {
		return model.Plan{}, fmt.Errorf("%s: VPN IP does not match the candidate; refresh and retry", c.Name)
	}
	if p.Access.Limited {
		return model.Plan{}, fmt.Errorf("%s is already managed by lazypivpn", c.Name)
	}
	if err := accessRefusal(st); err != nil {
		return model.Plan{}, err
	}
	oldRules := st.rulesV4 // what the limits were read from
	tk, err := access.TakeoverPlan(c, s.fsys, s.b.Paths().CCDDir, s.cfg.BackupDir, oldRules, s.now())
	if err != nil {
		return model.Plan{}, err
	}
	entries := st.entries()
	entries[c.Name] = entry{ip: c.VPNIP, acc: c.Access}
	fw, err := s.firewallPlan(st, entries, true)
	if err != nil {
		return model.Plan{}, err
	}
	// PersistPlan read rules.v4 itself: it must be what the takeover was computed from.
	if fw.persist.Backup.Content != string(oldRules) || fw.persist.Write.Path != rulesV4Path {
		return model.Plan{}, errors.New("unexpected persist plan or rules.v4 changed while planning; retry")
	}
	// The persisted file is the takeover's rules.v4 (old rules removed) with the block replaced.
	updated, err := access.ReplaceBlock(tk.NewRulesV4, fw.block)
	if err != nil {
		return model.Plan{}, err
	}
	fw.persist.SetContent(string(updated))

	var changes []model.Change
	if tk.Backup != nil {
		changes = append(changes, *tk.Backup)
	}
	changes = append(changes, fw.around(append(tk.Removals, tk.CCD)...)...)
	return s.newPlan(st, "Take over hand-written rules of "+c.Name, changes, true)
}
