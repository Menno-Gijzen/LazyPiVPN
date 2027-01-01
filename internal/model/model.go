// Package model defines the shared data types.
package model

import (
	"io/fs"
	"net/netip"
	"time"
)

type Target struct {
	IP    netip.Addr
	Proto string // "", "tcp", "udp"
	Ports []uint16
	Label string
}

type Access struct {
	Limited bool
	Targets []Target
}

type Session struct {
	Name, RealAddr    string
	VPNIP             netip.Addr
	Since             time.Time
	BytesIn, BytesOut uint64
}

type Profile struct {
	Name                        string
	Revoked                     bool
	RevokedAt, Created, Expires time.Time
	VPNIP                       netip.Addr
	OvpnPath                    string // "" = not on Pi
	Access                      Access
	LimitsOff                   bool // Access.Limited, but the firewall rules do not cover VPNIP
	Session                     *Session
	LastSeen                    time.Time
	LastSeenKnown               bool
}

// Expired reports whether the certificate has ended. It compares the end date,
// because the easy-rsa index says "V" until `easyrsa update-db` runs.
func (p Profile) Expired(now time.Time) bool {
	return !p.Expires.IsZero() && !now.Before(p.Expires)
}

type EventKind string // "connect", "disconnect", "timeout"

type LogEvent struct {
	Time time.Time
	Name string
	Kind EventKind
}

type ServerInfo struct {
	Running bool
	Backend string
	Network netip.Prefix
	Proto   string
	Port    int
	Dev     string
}

// ChangeKind is "write", "delete", "command", "disconnect" or "verify".
// "disconnect" drops the open connections of profile Args[0] through the
// OpenVPN management socket at Path; the device may reconnect. "verify" changes
// nothing: it fails the plan unless the certificate of Args[0] is revoked (and
// listed in the CRL at Path, if set).
type ChangeKind string

// Secret is text that must not be shown or logged; printing it gives "[hidden]".
type Secret string

func (Secret) String() string   { return "[hidden]" }
func (Secret) GoString() string { return "[hidden]" }

type Change struct {
	Kind          ChangeKind
	Path, Content string
	Args          []string
	Summary       string
	// Password answers the password prompt of a "command", which asks for it
	// twice ("" = no prompt). It goes to stdin, never into Args or Content.
	Password Secret
	// Perm is the file mode for "write" changes (0 = caller's default).
	Perm fs.FileMode
	// TolerateExit1 marks a "command" whose exit status 1 is not a failure,
	// e.g. `iptables -D` of a rule that is already gone, or `killall` of a
	// program that does not run. The applier ignores
	// exit 1 for these (any other failure still aborts).
	TolerateExit1 bool
	// Always marks a change that repairs what the change before it does. It
	// also runs when that one failed or the plan was cancelled.
	Always bool
}

// FileGuard is a precondition on a file: Apply refuses to run the plan, before
// its first change, if the file no longer matches what the planner saw.
type FileGuard struct {
	Path   string
	SHA256 string // hex digest of the content seen at plan time
	Absent bool   // the file did not exist at plan time
}

type Plan struct {
	Title   string
	Changes []Change
	// AddsLimited is the limited profile this plan creates ("" = none).
	AddsLimited string
	// Guards are checked by Apply before any change runs.
	Guards []FileGuard
}
