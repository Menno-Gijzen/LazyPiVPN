// Package backend defines the VPN management backend abstraction.
package backend

// Paths are the locations a backend works with.
type Paths struct {
	ServerConf, CCDDir, PKIDir, StatusFile, OvpnDir, Unit, InstallUser string
}

// Backend creates and revokes profiles through the VPN's own tooling.
type Backend interface {
	Name() string
	Paths() Paths
	// AddCommand returns the argv that creates a profile (used in plans). With
	// askPassword the command asks for the profile's password twice on stdin.
	AddCommand(name string, days int, askPassword bool) []string
	// RevokeCommand returns the argv that revokes a profile.
	RevokeCommand(name string) []string
	// OvpnPath is where the client's .ovpn file lives.
	OvpnPath(name string) string
}
