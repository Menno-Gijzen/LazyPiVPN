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
	Session                     *Session
	LastSeen                    time.Time
	LastSeenKnown               bool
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

type ChangeKind string // "write", "delete", "command"

type Change struct {
	Kind          ChangeKind
	Path, Content string
	Args          []string
	Summary       string
	// Perm is the file mode for "write" changes (0 = caller's default).
	Perm fs.FileMode
}

type Plan struct {
	Title   string
	Changes []Change
}
