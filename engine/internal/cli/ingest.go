package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/ingest"
	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
	"github.com/spf13/cobra"
)

var (
	nmapPath   string
	nucleiPath string
	outPath    string
)

var ingestCmd = &cobra.Command{
	Use:   "ingest",
	Short: "Parse scanner output into one normalized findings document",
	Long: `Ingest reads machine-readable scanner output, normalizes every result
into the shared Finding shape, and writes a single JSON document.

At least one input (--nmap or --nuclei) is required. Output goes to --out, or
to stdout when --out is omitted.`,
	RunE: runIngest,
}

func init() {
	ingestCmd.Flags().StringVar(&nmapPath, "nmap", "", "path to an Nmap XML file (-oX)")
	ingestCmd.Flags().StringVar(&nucleiPath, "nuclei", "", "path to a Nuclei JSON/JSONL file")
	ingestCmd.Flags().StringVarP(&outPath, "out", "o", "", "output file (default: stdout)")
	rootCmd.AddCommand(ingestCmd)
}

func runIngest(cmd *cobra.Command, args []string) error {
	if nmapPath == "" && nucleiPath == "" {
		return fmt.Errorf("provide at least one input: --nmap and/or --nuclei")
	}

	var findings []model.Finding

	if nmapPath != "" {
		fs, err := ingest.ParseNmap(nmapPath)
		if err != nil {
			return err
		}
		findings = append(findings, fs...)
	}
	if nucleiPath != "" {
		fs, err := ingest.ParseNuclei(nucleiPath)
		if err != nil {
			return err
		}
		findings = append(findings, fs...)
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
	fmt.Fprintf(os.Stderr, "wrote %d findings to %s\n", len(findings), outPath)
	return nil
}
