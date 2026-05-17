package main

import (
	"fmt"
	"os"

	"github.com/pypes-dev/sendready/internal/cli"
)

func main() {
	if err := cli.NewRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "sendready:", err)
		os.Exit(1)
	}
}
