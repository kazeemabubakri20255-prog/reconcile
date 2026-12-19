// Package model defines the Finding type: the normalized shape every scanner
// result is melted into, and the shared contract with the Python enrichment
// layer. The JSON tags here MUST match schema/finding.schema.json exactly.
package model

import (
	"crypto/sha1"
	"encoding/hex"
	"strings"
)

// Severity is the impact rating of a finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Rank returns a sortable weight, highest severity first (critical = 5).
// Used when ordering findings in the final report.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// SourceTool identifies which scanner produced a piece of evidence.
type SourceTool string

const (
	ToolNmap   SourceTool = "nmap"
	ToolNuclei SourceTool = "nuclei"
	ToolBurp   SourceTool = "burp"
	ToolZAP    SourceTool = "zap"
)

// Target is what a finding is about: a host, and optionally a port/service/url.
type Target struct {
	Host     string  `json:"host"`
	Port     *int    `json:"port,omitempty"`
	Protocol *string `json:"protocol,omitempty"`
	Service  *string `json:"service,omitempty"`
	URL      *string `json:"url,omitempty"`
}

// Evidence is a single tool's claim about a finding. A deduplicated finding
// may hold several Evidence entries from different tools.
type Evidence struct {
	SourceTool SourceTool `json:"source_tool"`
	Reference  string     `json:"reference"`
	Detail     *string    `json:"detail,omitempty"`
}

// Finding is one normalized security finding. The Go engine fills id, title,
// severity, target and evidence; the Python layer fills the enrichment and
// detection fields later.
type Finding struct {
	ID               string     `json:"id"`
	Title            string     `json:"title"`
	Severity         Severity   `json:"severity"`
	Target           Target     `json:"target"`
	Description      string     `json:"description,omitempty"`
	Evidence         []Evidence `json:"evidence"`
	CVEIDs           []string   `json:"cve_ids,omitempty"`
	CWEIDs           []string   `json:"cwe_ids,omitempty"`
	AttackTechniques []string   `json:"attack_techniques,omitempty"`
	CVSSScore        *float64   `json:"cvss_score,omitempty"`
	CVSSVector       *string    `json:"cvss_vector,omitempty"`
	Remediation      *string    `json:"remediation,omitempty"`
	Detection        *string    `json:"detection,omitempty"`
	Tags             []string   `json:"tags,omitempty"`
}

// Report is the top-level document the engine emits: the full set of
// normalized findings plus a little metadata about the run.
type Report struct {
	SchemaVersion string    `json:"schema_version"`
	GeneratedBy   string    `json:"generated_by"`
	Findings      []Finding `json:"findings"`
}

// MakeID builds a stable 12-hex identifier from the given parts. The same
// inputs always yield the same id; the ingest step uses it to name findings
// and the dedupe step uses it to name merged findings.
func MakeID(parts ...string) string {
	h := sha1.Sum([]byte(strings.ToLower(strings.Join(parts, "|"))))
	return hex.EncodeToString(h[:])[:12]
}
