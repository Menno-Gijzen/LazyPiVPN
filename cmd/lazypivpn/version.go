package main

import "runtime/debug"

// version is set by release builds: -ldflags "-X main.version=v1.2.3".
var version string

// versionString falls back to the module version that `go install …@v1.2.3` records.
func versionString() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "(devel)"
}
