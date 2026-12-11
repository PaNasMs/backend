package main

import (
	"context"
	"fmt"
	"os"

	"panasms.local/backend/internal/systemops/systemupdates"
)

func main() {
	if err := systemupdates.Run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
