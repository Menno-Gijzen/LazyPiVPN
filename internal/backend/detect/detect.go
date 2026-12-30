// Package detect picks the backend for a configuration. It lives apart from
// package backend so concrete backends can import backend without a cycle.
package detect

import (
	"errors"
	"fmt"

	"lazypivpn/internal/backend"
	"lazypivpn/internal/backend/pivpn"
	"lazypivpn/internal/config"
	"lazypivpn/internal/sys"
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
