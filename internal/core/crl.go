package core

import (
	"fmt"
	"io/fs"
	"os/user"
	"path"
	"strconv"
	"strings"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/openvpn"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

// crlWarnPrefix starts the snapshot warning for an unreadable CRL; the TUI
// keys its "press F" banner on it.
const crlWarnPrefix = "OpenVPN cannot read its CRL"

// crlState is the CRL file as the last snapshot found it. PiVPN's revoke
// leaves the CRL with easy-rsa's root:root 0600, which the privilege-dropped
// OpenVPN cannot read: every client is then refused.
type crlState struct {
	path       string // validated; empty = unknown, nothing to fix
	mode       fs.FileMode
	uid, gid   int
	ownerKnown bool
	unreadable bool
}

// validCRLPath accepts only what is safe to put in an argv.
func validCRLPath(p string) bool {
	return p != "" && path.IsAbs(p) && path.Clean(p) == p && !strings.HasPrefix(p, "-")
}

// lookupIDs resolves the configured runtime user/group names (seam for tests).
type idLookup struct {
	uid func(name string) (int, error)
	gid func(name string) (int, error)
}

func osLookup() idLookup {
	return idLookup{
		uid: func(n string) (int, error) {
			u, err := user.Lookup(n)
			if err != nil {
				return 0, err
			}
			return strconv.Atoi(u.Uid)
		},
		gid: func(n string) (int, error) {
			g, err := user.LookupGroup(n)
			if err != nil {
				return 0, err
			}
			return strconv.Atoi(g.Gid)
		},
	}
}

// readCRL stats the CRL and decides whether OpenVPN's runtime user can read it.
func (s *Service) readCRL(sc openvpn.ServerConf) crlState {
	var c crlState
	if !validCRLPath(sc.CRLPath) {
		return c
	}
	info, err := s.fsys.Stat(sc.CRLPath)
	if err != nil || info.IsDir() {
		return c
	}
	c.path, c.mode = sc.CRLPath, info.Mode().Perm()
	c.uid, c.gid, c.ownerKnown = sys.Owner(info)
	c.unreadable = !s.crlReadable(sc, c)
	return c
}

func (s *Service) crlReadable(sc openvpn.ServerConf, c crlState) bool {
	if sc.User == "" {
		return true // OpenVPN keeps running as root
	}
	if c.mode&0o004 != 0 {
		return true
	}
	if !c.ownerKnown {
		return false
	}
	if uid, err := s.ids.uid(sc.User); err == nil && uid == c.uid && c.mode&0o400 != 0 {
		return true
	}
	if sc.Group != "" {
		if gid, err := s.ids.gid(sc.Group); err == nil && gid == c.gid && c.mode&0o040 != 0 {
			return true
		}
	}
	return false
}

// crlMode is the mode the CRL gets: at least other-readable, never more
// permissive than 0644 (so never executable or group/world-writable). Simplest
// correct rule: (mode | 0044) & 0644. A 0640 CRL therefore becomes 0644 too;
// a CRL is public data, and this keeps working if the group changes.
func crlMode(m fs.FileMode) fs.FileMode { return (m.Perm() | 0o044) & 0o644 }

func (c crlState) chmodChange() model.Change {
	return model.Change{Kind: "command", Args: []string{"chmod", fmt.Sprintf("%04o", uint32(crlMode(c.mode))), c.path},
		Summary: "Keep the CRL readable for OpenVPN (PiVPN resets its permissions on revoke)"}
}

// fixChanges restores the CRL's recorded owner (revoke only) and makes it readable.
func (c crlState) fixChanges(restoreOwner bool) []model.Change {
	if c.path == "" {
		return nil
	}
	var out []model.Change
	if restoreOwner && c.ownerKnown {
		out = append(out, model.Change{Kind: "command",
			Args:    []string{"chown", fmt.Sprintf("%d:%d", c.uid, c.gid), c.path},
			Summary: "Keep the CRL readable for OpenVPN (PiVPN resets its permissions on revoke)"})
	}
	return append(out, c.chmodChange())
}
