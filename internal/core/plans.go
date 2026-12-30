package core

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"path"
	"sort"

	"lazypivpn/internal/access"
	"lazypivpn/internal/model"
	"lazypivpn/internal/openvpn"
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
	live, hooks, persist []model.Change
	block                string // the rules.v4 block
}

// firewallPlan regenerates the whole firewall (every client's rules) from
// entries: live restore, missing hooks, rules.v4 block. Hooks are included
// only if withHooks.
func (s *Service) firewallPlan(st *state, entries map[string]entry, withHooks bool) (firewall, error) {
	var fw firewall
	if st.hooksErr != nil {
		return fw, fmt.Errorf("firewall state unknown (%v): refresh and retry", st.hooksErr)
	}
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	var rules []access.Rule
	for _, n := range names {
		rs, err := access.RulesFor(s.cfg.Chain, s.inChain(), n, entries[n].ip, entries[n].acc, st.piAddrs)
		if err != nil {
			return fw, fmt.Errorf("rules for %s: %w", n, err)
		}
		rules = append(rules, rs...)
	}
	var err error
	if fw.live, err = access.LivePlan(s.cfg.Chain, s.inChain(), rules); err != nil {
		return fw, err
	}
	if withHooks {
		if fw.hooks, err = access.HookPlan(st.hooks, s.cfg.Chain, s.inChain(), st.dev); err != nil {
			return fw, err
		}
	}
	old, err := s.fsys.ReadFile(rulesV4Path)
	if err != nil {
		return fw, fmt.Errorf("read %s: %w", rulesV4Path, err)
	}
	block, err := access.RenderBlock(s.cfg.Chain, s.inChain(), st.dev, rules, access.HasDockerUser(old))
	if err != nil {
		return fw, err
	}
	fw.block = block
	fw.persist, err = access.PersistPlan(s.fsys, rulesV4Path, block, s.cfg.BackupDir, s.now())
	return fw, err
}

func (fw firewall) all() []model.Change {
	var out []model.Change
	out = append(out, fw.live...)
	out = append(out, fw.hooks...)
	return append(out, fw.persist...)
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

func (s *Service) addChange(name string, days int) model.Change {
	return model.Change{Kind: "command", Args: s.b.AddCommand(name, days),
		Summary: fmt.Sprintf("Create profile %s (valid %d days) with pivpn", name, days)}
}

func (s *Service) PlanAdd(name string, days int) (model.Plan, error) {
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
	return model.Plan{Title: "Add profile " + name, Changes: []model.Change{s.addChange(name, days)}}, nil
}

func (s *Service) PlanAddLimited(name string, days int, ip netip.Addr, targets []model.Target) (model.Plan, error) {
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
	if len(targets) == 0 {
		return model.Plan{}, errors.New("a limited profile needs at least one target")
	}
	for _, t := range targets {
		if err := access.ValidateTarget(t); err != nil {
			return model.Plan{}, fmt.Errorf("target %s: %w", t.IP, err)
		}
	}
	var used []netip.Addr
	for _, p := range st.profiles {
		if p.VPNIP.IsValid() {
			used = append(used, p.VPNIP)
		}
	}
	vip, err := access.AllocIP(st.network, used, ip)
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
	changes := []model.Change{
		s.addChange(name, days),
		{Kind: "write", Path: s.ccdPath(name), Content: string(ccd.Render()), Perm: 0o644,
			Summary: fmt.Sprintf("Set VPN IP %s and split tunnel to the allowed targets in %s", vip, s.ccdPath(name))},
	}
	return model.Plan{Title: "Add limited profile " + name, Changes: append(changes, fw.all()...)}, nil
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
	var changes []model.Change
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
			var used []netip.Addr
			for _, q := range st.profiles {
				if q.VPNIP.IsValid() {
					used = append(used, q.VPNIP)
				}
			}
			if vip, err = access.AllocIP(st.network, used, netip.Addr{}); err != nil {
				return model.Plan{}, err
			}
			cc.VPNIP, cc.Mask = vip, maskString(st.network.Bits())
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
	return model.Plan{Title: "Change access of " + name, Changes: append(changes, fw.all()...)}, nil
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
		changes = append(changes, fw.all()...)
	}
	if p.OvpnPath != "" {
		changes = append(changes, model.Change{Kind: "delete", Path: p.OvpnPath, Summary: "Delete " + p.OvpnPath})
	}
	return model.Plan{Title: "Revoke profile " + name, Changes: changes}, nil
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

// PlanRepairHooks re-loads the tool's chains and re-inserts missing jumps
// (after a reboot or a Docker restart).
func (s *Service) PlanRepairHooks() (model.Plan, error) {
	st, err := s.snapshotState()
	if err != nil {
		return model.Plan{}, err
	}
	if st.hooksErr != nil {
		return model.Plan{}, fmt.Errorf("firewall state unknown (%v): refresh and retry", st.hooksErr)
	}
	if len(missingHooks(st.hooks)) == 0 {
		return model.Plan{}, errors.New("all firewall hooks are present")
	}
	fw, err := s.firewallPlan(st, st.entries(), true)
	if err != nil {
		return model.Plan{}, err
	}
	// no rules.v4 change: the persisted block is already what we load
	return model.Plan{Title: "Re-apply firewall", Changes: append(fw.live, fw.hooks...)}, nil
}

// PlanTakeover converts a client's hand-written rules into lazypivpn access.
// Order: ccd backup, live load of ALL clients' rules (incl. the converted
// one), missing hooks, removal of the old rules, ccd write, rules.v4. The new
// limits are live before the old rules go.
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
	oldRules, err := s.fsys.ReadFile(rulesV4Path)
	if err != nil {
		return model.Plan{}, fmt.Errorf("read %s: %w", rulesV4Path, err)
	}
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
	if len(fw.persist) == 0 || fw.persist[0].Content != string(oldRules) {
		return model.Plan{}, errors.New("rules.v4 changed while planning; retry")
	}
	// The persisted file is the takeover's rules.v4 (old rules removed) with the block replaced.
	updated, err := access.ReplaceBlock(tk.NewRulesV4, fw.block)
	if err != nil {
		return model.Plan{}, err
	}
	fw.persist[1].Content, fw.persist[2].Content = string(updated), string(updated)

	var changes []model.Change
	if tk.Backup != nil {
		changes = append(changes, *tk.Backup)
	}
	changes = append(changes, fw.live...)
	changes = append(changes, fw.hooks...)
	changes = append(changes, tk.Removals...)
	changes = append(changes, tk.CCD)
	changes = append(changes, fw.persist...)
	return model.Plan{Title: "Take over hand-written rules of " + c.Name, Changes: changes}, nil
}
