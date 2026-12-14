package ingest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
)

func findByTitle(fs []model.Finding, title string) *model.Finding {
	for i := range fs {
		if fs[i].Title == title {
			return &fs[i]
		}
	}
	return nil
}

func parseBurpSample(t *testing.T) ScanResult {
	t.Helper()
	res, err := ParseBurp("../../testdata/burp-sample.xml")
	if err != nil {
		t.Fatalf("ParseBurp: %v", err)
	}
	return res
}

func TestParseBurpSkipsFalsePositives(t *testing.T) {
	res := parseBurpSample(t)
	if len(res.Findings) != 4 {
		t.Fatalf("expected 4 findings (5 issues, 1 false positive), got %d", len(res.Findings))
	}
	if findByTitle(res.Findings, "SQL injection") != nil {
		t.Fatal("an issue marked as a false positive was reported")
	}
}

func TestParseBurpXSSIsFullyMapped(t *testing.T) {
	f := findByTitle(parseBurpSample(t).Findings, "Cross-site scripting (reflected)")
	if f == nil {
		t.Fatal("XSS finding missing")
	}
	if f.Severity != model.SeverityHigh {
		t.Errorf("severity = %q, want high", f.Severity)
	}
	if f.Target.Host != "web.example.com" || f.Target.Port == nil || *f.Target.Port != 443 {
		t.Errorf("target = %+v, want web.example.com:443", f.Target)
	}
	if f.Target.URL == nil || *f.Target.URL != "https://web.example.com/search" {
		t.Errorf("url = %v", f.Target.URL)
	}
	if strings.Join(f.CWEIDs, ",") != "CWE-79,CWE-116" {
		t.Errorf("cwe = %v", f.CWEIDs)
	}
	ev := f.Evidence[0]
	if ev.SourceTool != model.ToolBurp || ev.Detail == nil || *ev.Detail != "/search [q URL parameter] (confidence: certain)" {
		t.Errorf("evidence = %+v", ev)
	}
	if f.Remediation == nil || !strings.Contains(*f.Remediation, "HTML-encode user-controllable data") {
		t.Errorf("remediation = %v", f.Remediation)
	}
}

func TestParseBurpTurnsAdvisoryHTMLIntoText(t *testing.T) {
	f := findByTitle(parseBurpSample(t).Findings, "Cross-site scripting (reflected)")
	if strings.ContainsAny(f.Description, "<>") && !strings.Contains(f.Description, "<script>alert(1)</script>") {
		t.Errorf("tags left in description: %q", f.Description)
	}
	// Entity-encoded payloads come back as text; the HTML renderer escapes them again.
	if !strings.Contains(f.Description, "The payload <script>alert(1)</script> was submitted") {
		t.Errorf("description = %q", f.Description)
	}
	if !strings.HasPrefix(f.Description, "The value of the q request parameter") {
		t.Errorf("issue detail should lead the description: %q", f.Description)
	}
}

func TestParseBurpNeverKeepsRequestsOrResponses(t *testing.T) {
	// The sample request carries "Cookie: session=secret" (base64). None of it may reach a finding.
	for _, f := range parseBurpSample(t).Findings {
		blob := f.Description + f.Title
		if f.Remediation != nil {
			blob += *f.Remediation
		}
		for _, e := range f.Evidence {
			if e.Detail != nil {
				blob += *e.Detail
			}
		}
		if strings.Contains(blob, "R0VUIC9zZWFyY2g") || strings.Contains(blob, "secret") {
			t.Fatalf("request data leaked into %q", f.Title)
		}
	}
}

func TestParseBurpExtractsCVEsAndConfidence(t *testing.T) {
	f := findByTitle(parseBurpSample(t).Findings, "Vulnerable JavaScript dependency")
	if strings.Join(f.CVEIDs, ",") != "CVE-2020-11022,CVE-2020-11023" {
		t.Errorf("cve = %v", f.CVEIDs)
	}
	if strings.Join(f.Tags, ",") != "confidence:tentative" {
		t.Errorf("tags = %v", f.Tags)
	}
	if f.Remediation == nil || !strings.HasPrefix(*f.Remediation, "Upgrade jQuery to 3.5.0") {
		t.Errorf("specific remediation should come first: %v", f.Remediation)
	}
}

func TestParseBurpInformationIsInfo(t *testing.T) {
	f := findByTitle(parseBurpSample(t).Findings, "Strict transport security not enforced")
	if f.Severity != model.SeverityInfo {
		t.Errorf("severity = %q, want info", f.Severity)
	}
}

func TestParseBurpRecordsOneAliasPerHost(t *testing.T) {
	res := parseBurpSample(t)
	if len(res.HostAliases) != 1 || res.HostAliases[0] != [2]string{"web.example.com", "10.10.10.5"} {
		t.Errorf("aliases = %v", res.HostAliases)
	}
}

func TestParseBurpStableIDs(t *testing.T) {
	a, b := parseBurpSample(t), parseBurpSample(t)
	for i := range a.Findings {
		if a.Findings[i].ID != b.Findings[i].ID {
			t.Fatal("ids differ between runs")
		}
	}
}

func TestParseBurpRejectsExternalEntities(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secret, []byte("TOP-SECRET-CONTENT"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := `<?xml version="1.0"?>
<!DOCTYPE issues [<!ENTITY xxe SYSTEM "file://` + secret + `">]>
<issues><issue><name>&xxe;</name><host>https://x.example</host><severity>High</severity></issue></issues>`
	path := filepath.Join(t.TempDir(), "evil.xml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ParseBurp(path)
	if err == nil {
		for _, f := range res.Findings {
			if strings.Contains(f.Title, "TOP-SECRET") {
				t.Fatal("external entity was resolved")
			}
		}
	}
}

func TestParseBurpErrors(t *testing.T) {
	if _, err := ParseBurp("does-not-exist.xml"); err == nil {
		t.Error("missing file should fail")
	}
	bad := filepath.Join(t.TempDir(), "bad.xml")
	_ = os.WriteFile(bad, []byte("<issues><issue>"), 0o600)
	if _, err := ParseBurp(bad); err == nil {
		t.Error("truncated xml should fail")
	}
}
