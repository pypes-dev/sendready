// Package cli wires the public sendready commands. M1 ships one command
// (`check <domain>`) so the package surface is intentionally small.
package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	sendreadydns "github.com/pypes-dev/sendready/internal/dns"
)

// NewRootCmd constructs the top-level `sendready` command.
func NewRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "sendready",
		Short:         "Is your cold-email domain ready to send?",
		Long:          "sendready runs the DNS authentication and deliverability checks that big-mailbox providers run against you, and tells you what to fix.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(NewCheckCmd())
	return root
}

// NewCheckCmd constructs `sendready check <domain>`.
func NewCheckCmd() *cobra.Command {
	var jsonOut bool
	var timeout time.Duration

	cmd := &cobra.Command{
		Use:   "check <domain>",
		Short: "Run all available checks against the given domain",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			return runCheck(ctx, cmd.OutOrStdout(), args[0], jsonOut)
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit results as JSON instead of plain text")
	cmd.Flags().DurationVar(&timeout, "timeout", 30*time.Second, "overall timeout for all checks")
	return cmd
}

// runCheck is exported via NewCheckCmd; split out for testability.
func runCheck(ctx context.Context, w io.Writer, domain string, jsonOut bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	resolver := sendreadydns.NewMiekgResolver()
	http := sendreadydns.DefaultHTTPClient()
	results := sendreadydns.RunAll(ctx, resolver, http, domain)
	return RenderResults(w, results, jsonOut)
}

// RenderResults writes results to w in the requested format.
func RenderResults(w io.Writer, results []sendreadydns.CheckResult, jsonOut bool) error {
	if jsonOut {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(results)
	}
	for _, r := range results {
		fmt.Fprintf(w, "%-8s %-5s %s\n", r.Name, r.Grade, r.Details)
		for _, rem := range r.Remediation {
			fmt.Fprintf(w, "         · %s\n", rem)
		}
	}
	return nil
}

// Execute runs the root command and returns its exit code. Used by tests.
func Execute() int {
	if err := NewRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "sendready:", err)
		return 1
	}
	return 0
}
