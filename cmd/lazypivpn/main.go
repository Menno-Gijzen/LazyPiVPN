package main

import (
	"context"
	"flag"
	"fmt"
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
	"github.com/Menno-Gijzen/LazyPiVPN/testdata"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	envFile := flag.String("env", "", "path to .env file")
	demo := flag.Bool("demo", false, "try lazypivpn on a made-up server; no root needed, nothing is changed")
	fixture := flag.String("fixture", "", "like --demo, but on a copy of this directory tree (e.g. testdata/demo)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("lazypivpn", versionString())
		return nil
	}
	if err := checkFlags(*demo, *fixture, *envFile); err != nil {
		return err
	}
	sandbox := *demo || *fixture != "" // work on a throw-away copy, run no real commands
	if !sandbox && os.Geteuid() != 0 {
		return fmt.Errorf(`lazypivpn needs root: run "sudo lazypivpn" (or try "lazypivpn --demo")`)
	}

	var (
		fsys   sys.FS
		runner sys.Runner = sys.ExecRunner{}
		now               = time.Now
	)
	if sandbox {
		// work on a throw-away copy so demo changes never touch the source
		tmp, err := os.MkdirTemp("", "lazypivpn-fixture-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		src, name := testdata.Demo(), "demo"
		if *fixture != "" {
			src, name = os.DirFS(*fixture), *fixture
		}
		if err := copyTree(src, tmp); err != nil {
			return fmt.Errorf("fixture %s: %w", name, err)
		}
		if *demo {
			now = demoClock()
			if *envFile, err = demoConfig(tmp); err != nil {
				return err
			}
		}
		fsys, runner = sys.FS{Root: tmp}, &sys.FixtureRunner{Dir: tmp, Now: now}
	}

	cfg, info, err := config.LoadInfo(*envFile)
	if err != nil {
		return err
	}

	// build makes the service and client environment for a configuration; the
	// settings screen calls it again after the env file changed.
	build := func(cfg config.Config) (*core.Service, tui.ClientEnv, error) {
		b, err := detect.Detect(cfg, fsys)
		if err != nil {
			return nil, tui.ClientEnv{}, err
		}
		svc := core.New(cfg, b, fsys, runner, now)
		if sandbox { // there is no OpenVPN to talk to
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
	if sandbox {
		// edits go to a file inside the temp copy, seeded from the loaded one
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
	p := tea.NewProgram(tui.New(svc, tui.WithClientEnv(env), tui.WithClock(now), tui.WithSettings(tui.SettingsEnv{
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
