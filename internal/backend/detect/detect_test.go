package detect

import (
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

func TestDetect_OpenVPNNotImplemented(t *testing.T) {
	_, err := Detect(config.Config{Backend: "openvpn"}, sys.FS{Root: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "not implemented yet") {
		t.Fatalf("err = %v", err)
	}
}

func TestDetect_AutoWithoutSetupVars(t *testing.T) {
	if _, err := Detect(config.Config{Backend: "auto"}, sys.FS{Root: t.TempDir()}); err == nil {
		t.Fatal("expected error")
	}
}
