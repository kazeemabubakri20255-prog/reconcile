// Command reconcile is the Go engine of the Reconcile toolchain: it ingests
// scanner output, normalizes it, and deduplicates findings into a single JSON
// document for the Python enrichment layer to consume.
package main

import (
	"fmt"
	"os"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "reconcile:", err)
		os.Exit(1)
	}
}
