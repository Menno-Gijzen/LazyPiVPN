package main

import (
	"flag"
	"fmt"
	"os"

	"lazypivpn/internal/config"
)

func main() {
	envFile := flag.String("env", "", "path to .env file")
	fixture := flag.String("fixture", "", "run against a fixture directory (no root needed)")
	flag.Parse()

	if *fixture == "" && os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, `lazypivpn needs root: run "sudo lazypivpn"`)
		os.Exit(1)
	}
	if _, err := config.Load(*envFile); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("ok")
}
