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
	// KeptOvpnPath is the second copy of the .ovpn file that the backend keeps.
	KeptOvpnPath(name string) string
	// ClientTemplatePath is the text every new .ovpn file starts with.
	ClientTemplatePath() string
	// KeyFiles are the files needed to make an .ovpn file again.
	KeyFiles(name string) []string
	// RestoreOvpnCommand returns the argv that copies KeptOvpnPath to OvpnPath.
	RestoreOvpnCommand(name string) []string
	// RemakeOvpnCommand returns the argv that makes the .ovpn file again for
	// the existing certificate.
	RemakeOvpnCommand(name string) []string
	// ClientNamesPath is the hosts file with the clients' names for Pi-hole. It
	// exists only when the backend was set up with Pi-hole.
	ClientNamesPath() string
	// ClientHostName is the client's name in that file.
	ClientHostName(name string) string
	// ReloadNamesCommand returns the argv that makes Pi-hole read it again.
	ReloadNamesCommand() []string
}
