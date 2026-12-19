package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/dedupe"
	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/ingest"
	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
	"github.com/spf13/cobra"
)

var (
	nmapPath   string
	nucleiPath string
	burpPath   string
	zapPath    string
	outPath    string
	noDedup    bool
)

var ingestCmd = &cobra.Command{
	Use:   "ingest",
	Short: "Parse scanner output into one normalized, deduplicated findings document",
	Long: `Ingest reads machine-readable scanner output, normalizes every result
into the shared Finding shape, merges duplicates reported by more than one
tool, and writes a single JSON document.

At least one input (--nmap, --nuclei, --burp or --zap) is required. Output goes to --out, or
to stdout when --out is omitted. Pass --no-dedup to see the raw findings before
merging.`,
	RunE: runIngest,
}

func init() {
	ingestCmd.Flags().StringVar(&nmapPath, "nmap", "", "path to an Nmap XML file (-oX)")
	ingestCmd.Flags().StringVar(&nucleiPath, "nuclei", "", "path to a Nuclei JSON/JSONL file")
	ingestCmd.Flags().StringVar(&burpPath, "burp", "", "path to a Burp Suite issues XML export")
	ingestCmd.Flags().StringVar(&zapPath, "zap", "", "path to a ZAP Traditional JSON report (-J)")
	ingestCmd.Flags().StringVarP(&outPath, "out", "o", "", "output file (default: stdout)")
	ingestCmd.Flags().BoolVar(&noDedup, "no-dedup", false, "skip merging duplicate findings")
	rootCmd.AddCommand(ingestCmd)
}

func runIngest(cmd *cobra.Command, args []string) error {
	if nmapPath == "" && nucleiPath == "" && burpPath == "" && zapPath == "" {
		return fmt.Errorf("provide at least one input: --nmap, --nuclei, --burp and/or --zap")
	}

	var findings []model.Finding
	var aliases [][2]string

	if nmapPath != "" {
		r, err := ingest.ParseNmap(nmapPath)
		if err != nil {
			return err
		}
		findings = append(findings, r.Findings...)
		aliases = append(aliases, r.HostAliases...)
	}
	if nucleiPath != "" {
		r, err := ingest.ParseNuclei(nucleiPath)
		if err != nil {
			return err
		}
		findings = append(findings, r.Findings...)
		aliases = append(aliases, r.HostAliases...)
	}

	if burpPath != "" {
		r, err := ingest.ParseBurp(burpPath)
		if err != nil {
			return err
		}
		findings = append(findings, r.Findings...)
		aliases = append(aliases, r.HostAliases...)
	}

	if zapPath != "" {
		r, err := ingest.ParseZAP(zapPath)
		if err != nil {
			return err
		}
		findings = append(findings, r.Findings...)
		aliases = append(aliases, r.HostAliases...)
	}

	rawCount := len(findings)
	if !noDedup {
		findings = dedupe.Merge(findings, aliases)
	}

	// Stable ordering: severity (high to low), then host, then title.
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := findings[i].Severity.Rank(), findings[j].Severity.Rank()
		if ri != rj {
			return ri > rj
		}
		if findings[i].Target.Host != findings[j].Target.Host {
			return findings[i].Target.Host < findings[j].Target.Host
		}
		return findings[i].Title < findings[j].Title
	})

	report := model.Report{
		SchemaVersion: "1.0",
		GeneratedBy:   "reconcile-engine/" + version,
		Findings:      findings,
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	data = append(data, '\n')

	if outPath == "" {
		_, err = os.Stdout.Write(data)
		return err
	}
	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if noDedup {
		fmt.Fprintf(os.Stderr, "wrote %d findings to %s\n", len(findings), outPath)
	} else {
		fmt.Fprintf(os.Stderr, "wrote %d findings to %s (%d raw, %d merged away)\n",
			len(findings), outPath, rawCount, rawCount-len(findings))
	}
	return nil
}
