// Package testdata holds the made-up server that `lazypivpn --demo` runs against.
package testdata

import (
	"embed"
	"io/fs"
)

//go:embed demo
var files embed.FS

// Demo returns the root of the demo server's file tree.
func Demo() fs.FS {
	sub, err := fs.Sub(files, "demo")
	if err != nil {
		panic(err) // only possible with an invalid constant path
	}
	return sub
}
