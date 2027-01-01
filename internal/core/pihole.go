package core

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"strings"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

// nameChanges returns the changes that give name the address ip, and no other,
// in the file Pi-hole reads client names from (an invalid ip removes the name).
// There are none without that file, or when it is right already. pivpnAdds says
// that pivpn appends a line for name earlier in the same plan.
//
// They go last in a plan: a wrong name must not stop anything else.
func (s *Service) nameChanges(name string, ip netip.Addr, pivpnAdds bool) ([]model.Change, error) {
	file := s.b.ClientNamesPath()
	raw, err := s.fsys.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil // no Pi-hole
	}
	if err != nil {
		return nil, fmt.Errorf("read Pi-hole's client names: %w", err)
	}
	host := s.b.ClientHostName(name)
	var b strings.Builder
	for _, l := range strings.SplitAfter(string(raw), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[1] == host {
			continue
		}
		b.WriteString(l)
	}
	summary := "Remove " + host + " from Pi-hole's client names in " + file
	if ip.IsValid() {
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteString("\n")
		}
		// at the end, where pivpn puts it
		fmt.Fprintf(&b, "%s %s\n", ip, host)
		summary = fmt.Sprintf("Set the address of %s to %s in %s, for Pi-hole", host, ip, file)
	}
	if !pivpnAdds && sameLines(string(raw), b.String()) {
		return nil, nil
	}
	return []model.Change{
		{Kind: "write", Path: file, Content: b.String(), Perm: 0o644, Summary: summary},
		{Kind: "command", Args: s.b.ReloadNamesCommand(), TolerateExit1: true, Summary: "Let Pi-hole read the client names again"},
	}, nil
}
