package main

import (
	"context"
	"fmt"
	"os"

	"panasms.local/backend/internal/systemops/host"
	"panasms.local/backend/internal/systemops/systemupdates"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "os-check" {
		if err := host.ScheduledCheck(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := systemupdates.Run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
