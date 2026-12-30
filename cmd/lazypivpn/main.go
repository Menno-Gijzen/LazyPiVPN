package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"lazypivpn/internal/backend/detect"
	"lazypivpn/internal/config"
	"lazypivpn/internal/core"
	"lazypivpn/internal/sys"
	"lazypivpn/internal/tui"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	envFile := flag.String("env", "", "path to .env file")
	fixture := flag.String("fixture", "", "demo mode: run against a copy of this directory tree (e.g. testdata/root); no root needed, nothing is changed")
	flag.Parse()

	if *fixture == "" && os.Geteuid() != 0 {
		return fmt.Errorf(`lazypivpn needs root: run "sudo lazypivpn"`)
	}
	cfg, err := config.Load(*envFile)
	if err != nil {
		return err
	}

	var (
		fsys   sys.FS
		runner sys.Runner = sys.ExecRunner{}
	)
	if *fixture != "" {
		// work on a throw-away copy so demo changes never touch the fixture
		tmp, err := os.MkdirTemp("", "lazypivpn-fixture-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		if err := copyTree(*fixture, tmp); err != nil {
			return fmt.Errorf("fixture %s: %w", *fixture, err)
		}
		fsys, runner = sys.FS{Root: tmp}, &sys.FixtureRunner{Dir: tmp}
	}

	b, err := detect.Detect(cfg, fsys)
	if err != nil {
		return err
	}
	svc := core.New(cfg, b, fsys, runner, time.Now)
	_, err = tea.NewProgram(tui.New(svc, tui.WithClientEnv(tui.ClientEnv{
		SSHTarget: cfg.SSHTarget, InstallUser: b.Paths().InstallUser,
		LANIP: tui.LocalLANIP, ReadFile: fsys.ReadFile,
	})), tea.WithAltScreen()).Run()
	return err
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), data, 0o644)
	})
}
