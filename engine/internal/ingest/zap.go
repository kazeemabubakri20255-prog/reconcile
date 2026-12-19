package ingest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
)

// The structs below mirror ZAP's "Traditional JSON Report": what zap-baseline.py
// and zap-full-scan.py write with -J, and the traditional-json report template.
// ZAP groups results by site, then by alert type, and lists every URL an alert
// was seen on as an "instance".
//
// Each instance's "evidence" and "attack" fields are deliberately not read: for
// alerts like "Session Management Response Identified" or "Information
// Disclosure - Sensitive Information in URL", evidence is the session token or
// secret itself, and a report must not spread it further.

type zapReport struct {
	Sites []zapSite `json:"site"`
}

type zapSite struct {
	Name   string     `json:"@name"`
	Host   string     `json:"@host"`
	Port   flexString `json:"@port"`
	Alerts []zapAlert `json:"alerts"`
}

type zapAlert struct {
	PluginID   flexString    `json:"pluginid"`
	AlertRef   flexString    `json:"alertRef"`
	Alert      string        `json:"alert"`
	Name       string        `json:"name"`
	RiskCode   flexString    `json:"riskcode"`
	Confidence flexString    `json:"confidence"`
	RiskDesc   string        `json:"riskdesc"`
	Desc       string        `json:"desc"`
	Instances  []zapInstance `json:"instances"`
	Count      flexString    `json:"count"`
	Solution   string        `json:"solution"`
	OtherInfo  string        `json:"otherinfo"`
	Reference  string        `json:"reference"`
	CWEID      flexString    `json:"cweid"`
}

type zapInstance struct {
	URI    string `json:"uri"`
	Method string `json:"method"`
	Param  string `json:"param"`
}

// flexString accepts a JSON string or number. The traditional report writes
// numbers as strings ("443", "2"), but other ZAP outputs and tools that
// re-export the format use real numbers.
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		*f = ""
		return nil
	}
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flexString(strings.TrimSpace(s))
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*f = flexString(n.String())
	return nil
}

// zapInstancesShown caps how many URLs one finding lists. "CSP header not set"
// can fire on every page of a site; the count says how many there were.
const zapInstancesShown = 5

// ParseZAP reads a ZAP Traditional JSON report and returns one Finding per
// alert type per site. Alerts ZAP marks as false positives (confidence 0) are
// skipped.
func ParseZAP(path string) (ScanResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ScanResult{}, fmt.Errorf("read zap file: %w", err)
	}
	var doc zapReport
	if err := json.Unmarshal(data, &doc); err != nil {
		return ScanResult{}, fmt.Errorf("parse zap json: %w", err)
	}
	if doc.Sites == nil {
		return ScanResult{}, fmt.Errorf("parse zap json: no \"site\" list; export the Traditional JSON report (-J)")
	}

	var res ScanResult
	for _, site := range doc.Sites {
		host, port := zapSiteAddress(site)
		if host == "" {
			continue
		}
		for _, a := range site.Alerts {
			if f, ok := zapFinding(site, host, port, a); ok {
				res.Findings = append(res.Findings, f)
			}
		}
	}
	return res, nil
}

func zapSiteAddress(s zapSite) (string, *int) {
	host, port := hostPortFromURL(s.Name)
	if h := strings.TrimSpace(s.Host); h != "" {
		host = h
	}
	if n, err := strconv.Atoi(string(s.Port)); err == nil {
		port = &n
	}
	return strings.ToLower(host), port
}

func zapFinding(site zapSite, host string, port *int, a zapAlert) (model.Finding, bool) {
	confidence, ok := zapConfidence(string(a.Confidence))
	if !ok {
		return model.Finding{}, false
	}
	title := strings.TrimSpace(a.Name)
	if title == "" {
		title = strings.TrimSpace(a.Alert)
	}
	if title == "" {
		return model.Finding{}, false
	}

	target := model.Target{Host: host, Port: port}
	if len(a.Instances) > 0 && strings.TrimSpace(a.Instances[0].URI) != "" {
		target.URL = ptr(strings.TrimSpace(a.Instances[0].URI))
	} else if site.Name != "" {
		target.URL = ptr(strings.TrimRight(site.Name, "/"))
	}

	ref := string(a.AlertRef)
	if ref == "" {
		ref = string(a.PluginID)
	}
	reference := title
	if ref != "" {
		reference += " [" + ref + "]"
	}
	evidence := model.Evidence{SourceTool: model.ToolZAP, Reference: reference}
	if detail := zapInstancesDetail(a, confidence); detail != "" {
		evidence.Detail = ptr(detail)
	}

	description := htmlToText(a.Desc)
	if other := htmlToText(a.OtherInfo); other != "" {
		description = joinParagraphs(description, other)
	}
	if refs := htmlToText(a.Reference); refs != "" {
		description = joinParagraphs(description, "References:\n"+refs)
	}

	var remediation *string
	if s := htmlToText(a.Solution); s != "" {
		remediation = ptr(s)
	}

	var cwes []string
	if n, err := strconv.Atoi(string(a.CWEID)); err == nil && n > 0 {
		cwes = []string{"CWE-" + strconv.Itoa(n)}
	}

	tags := []string{"confidence:" + confidence}
	if a.PluginID != "" {
		tags = append(tags, "zap-plugin:"+string(a.PluginID))
	}

	portText := ""
	if port != nil {
		portText = strconv.Itoa(*port)
	}
	return model.Finding{
		// One alert type on one site is one finding, however many URLs it fired on.
		ID:          model.MakeID("zap", host, portText, ref, title),
		Title:       title,
		Severity:    zapSeverity(string(a.RiskCode), a.RiskDesc),
		Target:      target,
		Description: description,
		Evidence:    []model.Evidence{evidence},
		CVEIDs:      dedupeStrings(upperAll(burpCVERe.FindAllString(a.Desc+" "+a.OtherInfo+" "+a.Reference, -1))),
		CWEIDs:      cwes,
		Remediation: remediation,
		Tags:        tags,
	}, true
}

// zapSeverity maps ZAP's risk code (0 informational to 3 high) onto ours. ZAP
// has no "critical". When the code is missing, the first word of riskdesc
// ("Medium (High)") is used instead.
func zapSeverity(code, desc string) model.Severity {
	if code == "" {
		code = strings.ToLower(strings.Fields(desc + " x")[0])
	}
	switch code {
	case "3", "high":
		return model.SeverityHigh
	case "2", "medium":
		return model.SeverityMedium
	case "1", "low":
		return model.SeverityLow
	default:
		return model.SeverityInfo
	}
}

// zapConfidence names ZAP's confidence code. Code 0 is ZAP's "false positive",
// which is dropped rather than reported.
func zapConfidence(code string) (string, bool) {
	switch code {
	case "0":
		return "", false
	case "1":
		return "low", true
	case "2":
		return "medium", true
	case "3":
		return "high", true
	case "4":
		return "confirmed", true
	default:
		return "unknown", true
	}
}

// zapInstancesDetail lists where the alert fired, e.g.
// "seen on 14 URLs: GET https://a/, GET https://a/login and 12 more (confidence: high)".
func zapInstancesDetail(a zapAlert, confidence string) string {
	var urls []string
	for _, in := range a.Instances {
		uri := strings.TrimSpace(in.URI)
		if uri == "" {
			continue
		}
		s := strings.TrimSpace(strings.ToUpper(in.Method) + " " + uri)
		if p := strings.TrimSpace(in.Param); p != "" {
			s += " [" + p + "]"
		}
		urls = append(urls, s)
	}
	total := len(urls)
	if n, err := strconv.Atoi(string(a.Count)); err == nil && n > total {
		total = n
	}

	shown := urls
	if len(shown) > zapInstancesShown {
		shown = shown[:zapInstancesShown]
	}
	var b strings.Builder
	switch {
	case total == 1 && len(shown) == 1:
		b.WriteString(shown[0])
	case total > 0:
		fmt.Fprintf(&b, "seen on %d URLs", total)
		if len(shown) > 0 {
			b.WriteString(": " + strings.Join(shown, ", "))
			if more := total - len(shown); more > 0 {
				fmt.Fprintf(&b, " and %d more", more)
			}
		}
	}
	if b.Len() > 0 {
		b.WriteString(" ")
	}
	b.WriteString("(confidence: " + confidence + ")")
	return b.String()
}

func joinParagraphs(a, b string) string {
	if a == "" {
		return b
	}
	return a + "\n\n" + b
}
