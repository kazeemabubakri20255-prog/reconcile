// Package cli wires up the reconcile command-line interface.
package cli

import "github.com/spf13/cobra"

const version = "0.2.0"

var rootCmd = &cobra.Command{
	Use:   "reconcile",
	Short: "Reconcile — turn raw scanner output into one clean, enriched set of findings",
	Long: `Reconcile is the Go engine of the Reconcile toolchain.

It ingests machine-readable output from security scanners (Nmap, Nuclei,
Burp Suite and ZAP), normalizes every result into a single Finding shape, and
deduplicates issues that more than one tool reported. The result is emitted as
JSON, which the Python enrichment layer then turns into a finished report.

This phase ships the skeleton and the shared data model; the ingest and dedupe
commands arrive in the next phases.`,
	Version: version,
}

// Execute runs the root command. Subcommands are registered from their own
// files via init() as they are added.
func Execute() error {
	return rootCmd.Execute()
}
