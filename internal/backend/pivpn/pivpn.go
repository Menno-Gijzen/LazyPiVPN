// Package pivpn implements the backend for a PiVPN (OpenVPN) install.
package pivpn

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/backend"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/openvpn"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

const (
	defaultSetupVars  = "/etc/pivpn/openvpn/setupVars.conf"
	defaultServerConf = "/etc/openvpn/server.conf"
	defaultPKIDir     = "/etc/openvpn/easy-rsa/pki"
	defaultUnit       = "openvpn@server"
)

// PiVPN is the PiVPN backend.
type PiVPN struct{ paths backend.Paths }

var _ backend.Backend = (*PiVPN)(nil)

// parseVars parses shell-style KEY=value lines; array values are ignored.
func parseVars(b []byte) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(v, "(") {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		m[strings.TrimSpace(k)] = v
	}
	return m
}

func orDefault(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

// Detect reads setupVars and server.conf; non-empty cfg paths override.
func Detect(cfg config.Config, fsys sys.FS) (*PiVPN, error) {
	svPath := orDefault(cfg.SetupVars, defaultSetupVars)
	raw, err := fsys.ReadFile(svPath)
	if err != nil {
		return nil, fmt.Errorf("read setupVars %s: %w", svPath, err)
	}
	vars := parseVars(raw)
	if vpn := vars["VPN"]; vpn != "openvpn" {
		if vpn == "" {
			return nil, fmt.Errorf("%s: VPN not set", svPath)
		}
		return nil, fmt.Errorf("unsupported PiVPN protocol %q (only openvpn is supported, not wireguard)", vpn)
	}
	if vars["install_user"] == "" || vars["install_home"] == "" {
		return nil, fmt.Errorf("%s: install_user/install_home missing", svPath)
	}

	scPath := orDefault(cfg.ServerConf, defaultServerConf)
	scRaw, err := fsys.ReadFile(scPath)
	if err != nil {
		return nil, fmt.Errorf("read server.conf %s: %w", scPath, err)
	}
	sc, err := openvpn.ParseServerConf(scRaw)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", scPath, err)
	}

	return &PiVPN{paths: backend.Paths{
		ServerConf:  scPath,
		CCDDir:      orDefault(cfg.CCDDir, sc.CCDDir),
		PKIDir:      orDefault(cfg.PKIDir, defaultPKIDir),
		StatusFile:  orDefault(cfg.StatusFile, sc.StatusFile),
		OvpnDir:     orDefault(cfg.OvpnDir, path.Join(vars["install_home"], "ovpns")),
		Unit:        orDefault(cfg.Unit, defaultUnit),
		InstallUser: vars["install_user"],
	}}, nil
}

func (p *PiVPN) Name() string         { return "pivpn" }
func (p *PiVPN) Paths() backend.Paths { return p.paths }
func (p *PiVPN) OvpnPath(name string) string {
	return path.Join(p.paths.OvpnDir, name+".ovpn")
}

// AddCommand never uses "-p <password>": that puts the password in the process
// list. Without -p and nopass, makeOVPN.sh reads it from stdin.
func (p *PiVPN) AddCommand(name string, days int, askPassword bool) []string {
	if askPassword {
		return []string{"pivpn", "add", "-n", name, "-d", strconv.Itoa(days)}
	}
	return []string{"pivpn", "add", "-n", name, "nopass", "-d", strconv.Itoa(days)}
}

// RevokeCommand builds the revoke argv. PiVPN's OpenVPN revoke (removeOVPN.sh)
// takes certificate names positionally and treats "-n" as a name; only
// "pivpn add" takes -n. The name is therefore passed positionally, which is
// safe only because core.ValidateName requires it to start with a letter or
// digit, so it can never be read as an option.
func (p *PiVPN) RevokeCommand(name string) []string {
	return []string{"pivpn", "revoke", "-y", name}
}

// KeptOvpnPath is the copy makeOVPN.sh leaves in the easy-rsa directory.
func (p *PiVPN) KeptOvpnPath(name string) string {
	return path.Join(p.paths.PKIDir, name+".ovpn")
}

func (p *PiVPN) ClientTemplatePath() string { return path.Join(p.paths.PKIDir, "Default.txt") }

func (p *PiVPN) KeyFiles(name string) []string {
	return []string{path.Join(p.paths.PKIDir, "issued", name+".crt"), path.Join(p.paths.PKIDir, "private", name+".key")}
}

// RestoreOvpnCommand gives the file the owner and mode that makeOVPN.sh uses.
func (p *PiVPN) RestoreOvpnCommand(name string) []string {
	u := p.paths.InstallUser
	return []string{"install", "-T", "-m", "640", "-o", u, "-g", u, p.KeptOvpnPath(name), p.OvpnPath(name)}
}

// RemakeOvpnCommand also appends a new ifconfig-push to the profile's ccd
// file; callers must put that file back.
func (p *PiVPN) RemakeOvpnCommand(name string) []string {
	return []string{"pivpn", "add", "-o", "-n", name}
}

// ClientNamesPath, ClientHostName and ReloadNamesCommand are what makeOVPN.sh
// and removeOVPN.sh use.
func (p *PiVPN) ClientNamesPath() string { return "/etc/pivpn/hosts.openvpn" }

func (p *PiVPN) ClientHostName(name string) string { return name + ".pivpn" }

func (p *PiVPN) ReloadNamesCommand() []string {
	return []string{"killall", "-SIGHUP", "pihole-FTL"}
}
