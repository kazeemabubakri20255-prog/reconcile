package ingest

import (
	"encoding/xml"
	"fmt"
	"html"
	"os"
	"regexp"
	"strings"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
)

// The structs below mirror the issue XML that Burp Suite exports from "Report
// selected issues" (Professional) and "Export issue data" (Enterprise/DAST).
// Request and response bodies are deliberately not read: they often carry
// session cookies and tokens, and the report doesn't need them.

type burpIssues struct {
	XMLName xml.Name    `xml:"issues"`
	Issues  []burpIssue `xml:"issue"`
}

type burpIssue struct {
	SerialNumber          string   `xml:"serialNumber"`
	Type                  string   `xml:"type"`
	Name                  string   `xml:"name"`
	Host                  burpHost `xml:"host"`
	Path                  string   `xml:"path"`
	Location              string   `xml:"location"`
	Severity              string   `xml:"severity"`
	Confidence            string   `xml:"confidence"`
	IssueBackground       string   `xml:"issueBackground"`
	RemediationBackground string   `xml:"remediationBackground"`
	IssueDetail           string   `xml:"issueDetail"`
	RemediationDetail     string   `xml:"remediationDetail"`
	Classifications       string   `xml:"vulnerabilityClassifications"`
}

type burpHost struct {
	URL string `xml:",chardata"`
	IP  string `xml:"ip,attr"`
}

var (
	cweRe     = regexp.MustCompile(`(?i)\bCWE-(\d+)\b`)
	burpCVERe = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`) // Burp text may write "cve-" in lower case
	tagRe     = regexp.MustCompile(`(?s)<[^>]*>`)
	wsRe      = regexp.MustCompile(`[ \t]+`)
	nlsRe     = regexp.MustCompile(`\n{3,}`)
	blocks    = strings.NewReplacer("</p>", "\n\n", "<br>", "\n", "<br/>", "\n", "<br />", "\n", "</li>", "\n", "<li>", "- ")
)

// ParseBurp reads a Burp Suite issues XML export and returns one Finding per
// issue, plus the hostname<->IP links Burp records for each host.
//
// Issues Burp marks as false positives are skipped. Go's encoding/xml never
// resolves external entities, so a hostile export can't read local files (XXE);
// an undeclared entity reference simply fails the parse.
func ParseBurp(path string) (ScanResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ScanResult{}, fmt.Errorf("read burp file: %w", err)
	}
	var doc burpIssues
	if err := xml.Unmarshal(data, &doc); err != nil {
		return ScanResult{}, fmt.Errorf("parse burp xml: %w", err)
	}

	res := ScanResult{Findings: make([]model.Finding, 0, len(doc.Issues))}
	seenAlias := map[[2]string]bool{}
	for _, issue := range doc.Issues {
		f, ok := burpFinding(issue)
		if !ok {
			continue
		}
		res.Findings = append(res.Findings, f)
		ip := strings.TrimSpace(issue.Host.IP)
		if alias := [2]string{f.Target.Host, ip}; ip != "" && ip != f.Target.Host && !seenAlias[alias] {
			seenAlias[alias] = true
			res.HostAliases = append(res.HostAliases, alias)
		}
	}
	return res, nil
}

func burpFinding(i burpIssue) (model.Finding, bool) {
	severity, ok := burpSeverity(i.Severity)
	if !ok {
		return model.Finding{}, false
	}
	base := strings.TrimRight(strings.TrimSpace(i.Host.URL), "/")
	host, port := hostPortFromURL(base)
	if host == "" {
		host = strings.TrimSpace(i.Host.IP)
	}

	target := model.Target{Host: host, Port: port}
	if base != "" {
		target.URL = ptr(base + i.Path)
	}

	confidence := strings.ToLower(strings.TrimSpace(i.Confidence))
	detail := strings.TrimSpace(i.Location)
	if confidence != "" {
		detail = strings.TrimSpace(detail + " (confidence: " + confidence + ")")
	}
	evidence := model.Evidence{SourceTool: model.ToolBurp, Reference: i.Name}
	if detail != "" {
		evidence.Detail = ptr(detail)
	}

	description := htmlToText(i.IssueDetail)
	if background := htmlToText(i.IssueBackground); background != "" {
		if description != "" {
			description += "\n\n"
		}
		description += background
	}

	var remediation *string
	if r := htmlToText(i.RemediationDetail + "\n\n" + i.RemediationBackground); r != "" {
		remediation = ptr(r)
	}

	var tags []string
	if confidence != "" {
		tags = append(tags, "confidence:"+confidence)
	}

	return model.Finding{
		// One issue type at one location on one host is one finding, however many times it was reported.
		ID:          model.MakeID("burp", host, i.Type, i.Name, i.Location),
		Title:       i.Name,
		Severity:    severity,
		Target:      target,
		Description: description,
		Evidence:    []model.Evidence{evidence},
		CVEIDs:      dedupeStrings(upperAll(burpCVERe.FindAllString(i.IssueDetail+" "+i.Classifications, -1))),
		CWEIDs:      dedupeStrings(cweIDs(i.Classifications)),
		Remediation: remediation,
		Tags:        tags,
	}, true
}

// burpSeverity maps Burp's severity names onto ours. Burp has no "critical";
// "False positive" issues are dropped rather than reported.
func burpSeverity(s string) (model.Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return model.SeverityHigh, true
	case "medium":
		return model.SeverityMedium, true
	case "low":
		return model.SeverityLow, true
	case "false positive":
		return "", false
	default: // "Information" and anything new
		return model.SeverityInfo, true
	}
}

func cweIDs(classifications string) []string {
	var out []string
	for _, m := range cweRe.FindAllStringSubmatch(classifications, -1) {
		out = append(out, "CWE-"+m[1])
	}
	return out
}

func upperAll(in []string) []string {
	for i := range in {
		in[i] = strings.ToUpper(in[i])
	}
	return in
}

// htmlToText turns Burp's HTML advisory text into plain paragraphs. The result
// is still treated as untrusted: the renderer escapes it.
func htmlToText(s string) string {
	s = blocks.Replace(s)
	s = tagRe.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(wsRe.ReplaceAllString(l, " "))
	}
	s = strings.Join(lines, "\n")
	return strings.TrimSpace(nlsRe.ReplaceAllString(s, "\n\n"))
}
