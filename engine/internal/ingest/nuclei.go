package ingest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
)

// The structs below mirror the subset of a Nuclei result we consume. Nuclei's
// output has shifted across versions, so a few fields are parsed defensively
// (see parseTags).

type nucleiResult struct {
	TemplateID string     `json:"template-id"`
	Type       string     `json:"type"`
	Host       string     `json:"host"`
	MatchedAt  string     `json:"matched-at"`
	IP         string     `json:"ip"`
	Info       nucleiInfo `json:"info"`
}

type nucleiInfo struct {
	Name           string               `json:"name"`
	Severity       string               `json:"severity"`
	Description    string               `json:"description"`
	Tags           json.RawMessage      `json:"tags"` // string OR []string across versions
	Classification nucleiClassification `json:"classification"`
}

type nucleiClassification struct {
	CVEID       []string `json:"cve-id"`
	CWEID       []string `json:"cwe-id"`
	CVSSMetrics string   `json:"cvss-metrics"`
	CVSSScore   float64  `json:"cvss-score"`
}

// ParseNuclei reads a Nuclei output file and returns one Finding per result,
// plus the hostname<->IP links observed (so the dedupe step can unify hosts).
func ParseNuclei(path string) (ScanResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ScanResult{}, fmt.Errorf("read nuclei file: %w", err)
	}
	results, err := decodeNucleiResults(data)
	if err != nil {
		return ScanResult{}, err
	}

	res := ScanResult{Findings: make([]model.Finding, 0, len(results))}
	for _, r := range results {
		res.Findings = append(res.Findings, nucleiFinding(r))
		if host, _ := hostPortFromURL(r.Host); host != "" && r.IP != "" && host != r.IP {
			res.HostAliases = append(res.HostAliases, [2]string{host, r.IP})
		}
	}
	return res, nil
}

// decodeNucleiResults accepts either a JSON array (-json) or line-delimited
// objects (-jsonl), so Reconcile works with both Nuclei output modes.
func decodeNucleiResults(data []byte) ([]nucleiResult, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}

	if trimmed[0] == '[' {
		var arr []nucleiResult
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, fmt.Errorf("parse nuclei json array: %w", err)
		}
		return arr, nil
	}

	var out []nucleiResult
	sc := bufio.NewScanner(bytes.NewReader(trimmed))
	sc.Buffer(make([]byte, 0, 1024*1024), 8*1024*1024) // tolerate long lines
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var r nucleiResult
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, fmt.Errorf("parse nuclei jsonl line %d: %w", line, err)
		}
		out = append(out, r)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan nuclei jsonl: %w", err)
	}
	return out, nil
}

func nucleiFinding(r nucleiResult) model.Finding {
	host, port := hostPortFromURL(r.Host)
	if host == "" {
		host = r.Host
	}

	target := model.Target{Host: host, Port: port}
	if r.MatchedAt != "" {
		target.URL = ptr(r.MatchedAt)
	}

	evidence := []model.Evidence{{SourceTool: model.ToolNuclei, Reference: r.TemplateID}}
	if r.MatchedAt != "" {
		evidence[0].Detail = ptr("matched at " + r.MatchedAt)
	}

	var cvss *float64
	if r.Info.Classification.CVSSScore > 0 {
		cvss = ptr(r.Info.Classification.CVSSScore)
	}
	var vector *string
	if r.Info.Classification.CVSSMetrics != "" {
		vector = ptr(r.Info.Classification.CVSSMetrics)
	}

	title := r.Info.Name
	if title == "" {
		title = r.TemplateID
	}

	return model.Finding{
		ID:          model.MakeID("nuclei", host, r.TemplateID),
		Title:       title,
		Severity:    normalizeSeverity(r.Info.Severity),
		Target:      target,
		Description: r.Info.Description,
		Evidence:    evidence,
		CVEIDs:      dedupeStrings(r.Info.Classification.CVEID),
		CWEIDs:      dedupeStrings(r.Info.Classification.CWEID),
		CVSSScore:   cvss,
		CVSSVector:  vector,
		Tags:        parseTags(r.Info.Tags),
	}
}

// normalizeSeverity maps a tool severity string onto our enum, defaulting to
// info for anything unrecognized.
func normalizeSeverity(s string) model.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return model.SeverityCritical
	case "high":
		return model.SeverityHigh
	case "medium":
		return model.SeverityMedium
	case "low":
		return model.SeverityLow
	default:
		return model.SeverityInfo
	}
}

// parseTags handles both shapes Nuclei has used for info.tags: a JSON array of
// strings, or a single comma-separated string.
func parseTags(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		var out []string
		for _, t := range strings.Split(s, ",") {
			if t = strings.TrimSpace(t); t != "" {
				out = append(out, t)
			}
		}
		return out
	}
	return nil
}
