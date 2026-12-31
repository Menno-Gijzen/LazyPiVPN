package main

import (
	"context"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/backend/detect"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/core"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/tui"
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
	cfg, info, err := config.LoadInfo(*envFile)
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

	// build makes the service and client environment for a configuration; the
	// settings screen calls it again after the env file changed.
	build := func(cfg config.Config) (*core.Service, tui.ClientEnv, error) {
		b, err := detect.Detect(cfg, fsys)
		if err != nil {
			return nil, tui.ClientEnv{}, err
		}
		svc := core.New(cfg, b, fsys, runner, time.Now)
		if *fixture != "" { // demo: there is no OpenVPN to talk to
			svc.SetDisconnector(func(context.Context, string, string) error { return nil })
		}
		return svc, tui.ClientEnv{
			SSHTarget: cfg.SSHTarget, InstallUser: b.Paths().InstallUser,
			LANIP: tui.LocalLANIP, ReadFile: fsys.ReadFile,
		}, nil
	}
	svc, env, err := build(cfg)
	if err != nil {
		return err
	}

	// The settings screen writes the env file that was loaded, else a new one.
	envPath := info.File
	if envPath == "" {
		envPath = config.DefaultEnvPath()
	}
	if envPath, err = filepath.Abs(envPath); err != nil {
		return err
	}
	if *fixture != "" {
		// demo: edits go to a file inside the temp copy, seeded from the loaded one
		real := envPath
		envPath = "/lazypivpn.env"
		if info.File != "" {
			if data, err := os.ReadFile(real); err == nil {
				if err := fsys.WriteFile(envPath, data, 0o600); err != nil {
					return err
				}
			}
		}
	}
	// Signals are ours, not Bubble Tea's: SIGINT/SIGTERM/SIGHUP quit the UI,
	// except while a plan is being applied — then the quit waits until the
	// apply has finished (tui.SignalMsg). Staying registered until main
	// returns keeps them from killing the process mid-plan.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	p := tea.NewProgram(tui.New(svc, tui.WithClientEnv(env), tui.WithSettings(tui.SettingsEnv{
		FS: fsys, Cfg: cfg, Info: info, Path: envPath, Reload: build,
	})), tea.WithAltScreen(), tea.WithMouseCellMotion(), tea.WithoutSignalHandler())
	go func() {
		for range sigs {
			p.Send(tui.SignalMsg{}) // no-op once the program has ended
		}
	}()
	m, err := p.Run()
	// The UI can end while an apply still runs (e.g. the terminal went away
	// and input failed): let the plan finish before the process exits.
	tui.WaitApply(m)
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
