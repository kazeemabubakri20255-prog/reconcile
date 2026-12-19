package ingest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
)

func parseZAPSample(t *testing.T) ScanResult {
	t.Helper()
	res, err := ParseZAP("../../testdata/zap-sample.json")
	if err != nil {
		t.Fatalf("ParseZAP: %v", err)
	}
	return res
}

func writeZAP(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "zap.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestParseZAPSkipsFalsePositives(t *testing.T) {
	res := parseZAPSample(t)
	if len(res.Findings) != 5 {
		t.Fatalf("expected 5 findings (6 alerts, 1 false positive), got %d", len(res.Findings))
	}
	if findByTitle(res.Findings, "SQL Injection") != nil {
		t.Fatal("an alert marked as a false positive was reported")
	}
}

func TestParseZAPMapsRiskAndSite(t *testing.T) {
	res := parseZAPSample(t)
	csp := findByTitle(res.Findings, "Content Security Policy (CSP) Header Not Set")
	if csp == nil {
		t.Fatal("CSP finding missing")
	}
	if csp.Severity != model.SeverityMedium {
		t.Errorf("severity = %q, want medium", csp.Severity)
	}
	if csp.Target.Host != "web.example.com" || csp.Target.Port == nil || *csp.Target.Port != 443 {
		t.Errorf("target = %+v, want web.example.com:443", csp.Target)
	}
	if strings.Join(csp.CWEIDs, ",") != "CWE-693" {
		t.Errorf("cwe = %v", csp.CWEIDs)
	}
	if strings.Join(csp.Tags, ",") != "confidence:high,zap-plugin:10038" {
		t.Errorf("tags = %v", csp.Tags)
	}
	if csp.Remediation == nil || !strings.Contains(*csp.Remediation, "set the Content-Security-Policy header") {
		t.Errorf("remediation = %v", csp.Remediation)
	}
	if !strings.Contains(csp.Description, "References:\nhttps://developer.mozilla.org") {
		t.Errorf("references missing from description: %q", csp.Description)
	}

	dir := findByTitle(res.Findings, "Directory Browsing")
	if dir == nil || dir.Target.Host != "10.10.10.6" || *dir.Target.Port != 8080 {
		t.Fatalf("second site not read: %+v", dir)
	}
	if info := findByTitle(res.Findings, "Session Management Response Identified"); info.Severity != model.SeverityInfo || info.CWEIDs != nil {
		t.Errorf("informational alert with cweid -1: %+v", info)
	}
}

func TestParseZAPSummarisesManyURLs(t *testing.T) {
	f := findByTitle(parseZAPSample(t).Findings, "Content Security Policy (CSP) Header Not Set")
	d := *f.Evidence[0].Detail
	// count says 14 although only 6 instances were exported; 5 are listed.
	if !strings.HasPrefix(d, "seen on 14 URLs: GET https://web.example.com/, ") ||
		!strings.HasSuffix(d, " and 9 more (confidence: high)") {
		t.Errorf("detail = %q", d)
	}
	if f.Evidence[0].SourceTool != model.ToolZAP || f.Evidence[0].Reference != "Content Security Policy (CSP) Header Not Set [10038-1]" {
		t.Errorf("evidence = %+v", f.Evidence[0])
	}
	if f.Target.URL == nil || *f.Target.URL != "https://web.example.com/" {
		t.Errorf("url = %v", f.Target.URL)
	}
}

func TestParseZAPKeepsParamsButNeverEvidenceValues(t *testing.T) {
	// The session alert's evidence is the token itself. The parameter name is useful; the value must not leak.
	for _, f := range parseZAPSample(t).Findings {
		blob := f.Title + f.Description
		if f.Remediation != nil {
			blob += *f.Remediation
		}
		for _, e := range f.Evidence {
			if e.Detail != nil {
				blob += *e.Detail
			}
		}
		if strings.Contains(blob, "s3ss10n-T0KEN") {
			t.Fatalf("instance evidence leaked into %q", f.Title)
		}
	}
	f := findByTitle(parseZAPSample(t).Findings, "Session Management Response Identified")
	if d := *f.Evidence[0].Detail; d != "POST https://web.example.com/login [session] (confidence: medium)" {
		t.Errorf("detail = %q", d)
	}
}

func TestParseZAPExtractsCVEs(t *testing.T) {
	f := findByTitle(parseZAPSample(t).Findings, "Vulnerable JS Library")
	if strings.Join(f.CVEIDs, ",") != "CVE-2020-11022,CVE-2020-11023" {
		t.Errorf("cve = %v", f.CVEIDs)
	}
}

func TestParseZAPAcceptsNumbersAndRiskdescFallback(t *testing.T) {
	path := writeZAP(t, `{"site":[{"@name":"http://lab.example:8000","@host":"","@port":8000,
		"alerts":[{"pluginid":10202,"name":"Absence of Anti-CSRF Tokens","riskdesc":"Low (Medium)",
		"confidence":2,"cweid":352,"count":2,"instances":[{"uri":"http://lab.example:8000/form","method":"get"}]}]}]}`)
	res, err := ParseZAP(path)
	if err != nil {
		t.Fatal(err)
	}
	f := res.Findings[0]
	if f.Target.Host != "lab.example" || *f.Target.Port != 8000 {
		t.Errorf("target = %+v", f.Target)
	}
	if f.Severity != model.SeverityLow || strings.Join(f.CWEIDs, ",") != "CWE-352" {
		t.Errorf("severity %q cwe %v", f.Severity, f.CWEIDs)
	}
	if d := *f.Evidence[0].Detail; d != "seen on 2 URLs: GET http://lab.example:8000/form and 1 more (confidence: medium)" {
		t.Errorf("detail = %q", d)
	}
}

func TestParseZAPStableIDs(t *testing.T) {
	a, b := parseZAPSample(t), parseZAPSample(t)
	seen := map[string]bool{}
	for i := range a.Findings {
		if a.Findings[i].ID != b.Findings[i].ID {
			t.Fatal("ids differ between runs")
		}
		if seen[a.Findings[i].ID] {
			t.Fatalf("duplicate id %s", a.Findings[i].ID)
		}
		seen[a.Findings[i].ID] = true
	}
}

func TestParseZAPErrors(t *testing.T) {
	if _, err := ParseZAP("does-not-exist.json"); err == nil {
		t.Error("missing file should fail")
	}
	if _, err := ParseZAP(writeZAP(t, `{"site":[`)); err == nil {
		t.Error("truncated json should fail")
	}
	// A ZAP SARIF or XML report saved as .json is the likely mistake: say which export is needed.
	_, err := ParseZAP(writeZAP(t, `{"version":"2.1.0","runs":[]}`))
	if err == nil || !strings.Contains(err.Error(), "Traditional JSON") {
		t.Errorf("err = %v", err)
	}
}
