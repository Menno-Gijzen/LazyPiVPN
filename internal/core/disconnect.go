package core

import (
	"context"
	"fmt"
	"path"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/openvpn"
)

// Disconnector drops the open connections of a profile through the OpenVPN
// management socket.
type Disconnector func(ctx context.Context, socket, name string) error

// SetDisconnector replaces the real management client (demo mode, tests).
func (s *Service) SetDisconnector(d Disconnector) { s.disconnect = d }

// ManagementSetupError means server.conf has no management socket lazypivpn
// can use.
type ManagementSetupError struct {
	ServerConf, Unit string
	Unsupported      bool // there is a management line, but not a plain unix socket
}

func (e *ManagementSetupError) Error() string {
	if e.Unsupported {
		return "the management line in " + e.ServerConf + " is not a unix socket without a password"
	}
	return "OpenVPN's management socket is not turned on in " + e.ServerConf
}

// Lines explains the one-time setup.
func (e *ManagementSetupError) Lines() []string {
	verb := "Add these lines to "
	if e.Unsupported {
		verb = "To use it here, replace that line with these in "
	}
	return []string{
		"Not possible yet: " + e.Error() + ".",
		"",
		verb + e.ServerConf + ":",
		"",
		"  management /run/openvpn-mgmt.sock unix",
		"  management-client-user root",
		"",
		"Then run (all clients reconnect briefly):",
		"",
		"  sudo systemctl restart " + e.Unit,
		"",
		"Keep the second line: without it every user on this server can control the VPN.",
	}
}

// PlanDisconnect drops the open connections of one profile and leaves all
// others alone. The device may reconnect.
func (s *Service) PlanDisconnect(name string) (model.Plan, error) {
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
	if p.Session == nil {
		return model.Plan{}, fmt.Errorf("%s is not connected", name)
	}
	paths := s.b.Paths()
	b, err := s.fsys.ReadFile(paths.ServerConf)
	if err != nil {
		return model.Plan{}, fmt.Errorf("read %s: %w", paths.ServerConf, err)
	}
	sc, err := openvpn.ParseServerConf(b)
	if err != nil {
		return model.Plan{}, fmt.Errorf("parse %s: %w", paths.ServerConf, err)
	}
	m := sc.Management
	if len(m) != 2 || m[1] != "unix" || !path.IsAbs(m[0]) {
		return model.Plan{}, &ManagementSetupError{ServerConf: paths.ServerConf, Unit: paths.Unit, Unsupported: len(m) > 0}
	}
	return model.Plan{Title: "Disconnect " + name, Changes: []model.Change{{
		Kind: "disconnect", Path: m[0], Args: []string{name},
		Summary: "Disconnect " + name + " through " + m[0] + " (other clients stay connected)",
	}}}, nil
}
