// Package detect picks the backend for a configuration. It lives apart from
// package backend so concrete backends can import backend without a cycle.
package detect

import (
	"errors"
	"fmt"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/backend"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/backend/pivpn"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

// Detect returns the backend selected by cfg.Backend ("auto", "pivpn", "openvpn").
func Detect(cfg config.Config, fsys sys.FS) (backend.Backend, error) {
	switch cfg.Backend {
	case "", "auto", "pivpn":
		b, err := pivpn.Detect(cfg, fsys)
		if err != nil {
			return nil, err
		}
		return b, nil
	case "openvpn":
		return nil, errors.New("plain OpenVPN backend not implemented yet")
	default:
		return nil, fmt.Errorf("unknown backend %q", cfg.Backend)
	}
}
