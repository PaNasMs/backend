package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"panasms.local/backend/internal/homeassistant"
	"panasms.local/backend/internal/systemops/systemupdates"
)

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "home-assistant":
			return homeassistant.Admin(args[1:])
		case "maintenance":
			return systemupdates.Maintenance(context.Background(), args[1:])
		case "tls":
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if err := systemupdates.TLS(ctx, args[1:]); err != nil {
				return err
			}
			protocol := "http"
			if args[1] == "enable" {
				protocol = "https"
			}
			fmt.Printf("Protocol changed. Open the same NAS address and port using %s.\n", protocol)
			return nil
		case "inspect-hardware":
			if len(args) == 1 {
				return json.NewEncoder(os.Stdout).Encode(inspect("/"))
			}
		case "uninstall":
			return uninstall(args[1:])
		}
	}
	return errors.New("Unknown administration command")
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		var status *exec.ExitError
		if errors.As(err, &status) && status.ExitCode() > 0 {
			os.Exit(status.ExitCode())
		}
		if errors.Is(err, errRetained) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}
