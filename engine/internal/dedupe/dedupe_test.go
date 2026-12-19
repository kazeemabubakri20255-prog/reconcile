package dedupe

import (
	"testing"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/ingest"
	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
)

// loadSample parses both sample scans and returns their combined findings and
// host aliases, exactly as the ingest command would.
func loadSample(t *testing.T) ([]model.Finding, [][2]string) {
	t.Helper()
	nm, err := ingest.ParseNmap("../../testdata/nmap-sample.xml")
	if err != nil {
		t.Fatalf("ParseNmap: %v", err)
	}
	nu, err := ingest.ParseNuclei("../../testdata/nuclei-sample.jsonl")
	if err != nil {
		t.Fatalf("ParseNuclei: %v", err)
	}
	findings := append(append([]model.Finding{}, nm.Findings...), nu.Findings...)
	aliases := append(append([][2]string{}, nm.HostAliases...), nu.HostAliases...)
	return findings, aliases
}

func withCVE(fs []model.Finding, cve string) *model.Finding {
	for i := range fs {
		for _, c := range fs[i].CVEIDs {
			if c == cve {
				return &fs[i]
			}
		}
	}
	return nil
}

func hasTemplate(fs []model.Finding, ref string) bool {
	for i := range fs {
		for _, e := range fs[i].Evidence {
			if e.Reference == ref {
				return true
			}
		}
	}
	return false
}

func TestMergeCollapsesCrossToolDuplicate(t *testing.T) {
	findings, aliases := loadSample(t)
	// 7 raw findings; the Apache issue is reported by both tools -> 6 merged.
	if len(findings) != 7 {
		t.Fatalf("expected 7 raw findings, got %d", len(findings))
	}
	merged := Merge(findings, aliases)
	if len(merged) != 6 {
		t.Fatalf("expected 6 findings after dedupe, got %d", len(merged))
	}
}

func TestMergedFindingIsRicherThanEither(t *testing.T) {
	findings, aliases := loadSample(t)
	merged := Merge(findings, aliases)

	apache := withCVE(merged, "CVE-2021-41773")
	if apache == nil {
		t.Fatal("merged Apache finding missing")
	}

	// Highest severity is kept (critical from Nuclei beats medium from Nmap).
	if apache.Severity != model.SeverityCritical {
		t.Errorf("expected critical severity, got %s", apache.Severity)
	}
	// CVEs from both tools are unioned.
	gotCVEs := map[string]bool{}
	for _, c := range apache.CVEIDs {
		gotCVEs[c] = true
	}
	if !gotCVEs["CVE-2021-41773"] || !gotCVEs["CVE-2021-42013"] {
		t.Errorf("expected both CVEs unioned, got %v", apache.CVEIDs)
	}
	// Evidence comes from both tools.
	tools := map[model.SourceTool]bool{}
	for _, e := range apache.Evidence {
		tools[e.SourceTool] = true
	}
	if !tools[model.ToolNmap] || !tools[model.ToolNuclei] {
		t.Errorf("expected evidence from both nmap and nuclei, got %+v", apache.Evidence)
	}
	// Host is canonicalized to the hostname, not the IP.
	if apache.Target.Host != "web.example.com" {
		t.Errorf("expected canonical host web.example.com, got %s", apache.Target.Host)
	}
	// Enrichment (CVSS) carries through.
	if apache.CVSSScore == nil || *apache.CVSSScore != 9.8 {
		t.Errorf("expected cvss 9.8, got %v", apache.CVSSScore)
	}
}

func TestMergeDoesNotOverMergeDistinctIssues(t *testing.T) {
	findings, aliases := loadSample(t)
	merged := Merge(findings, aliases)

	// tls-version and the mysql auth finding share a host/port with other
	// findings but are distinct issues; they must survive on their own.
	if !hasTemplate(merged, "tls-version") {
		t.Error("tls-version was wrongly merged away")
	}
	if !hasTemplate(merged, "mysql-native-password") {
		t.Error("mysql-native-password was wrongly merged away")
	}
}

func TestMergeEmpty(t *testing.T) {
	if got := Merge(nil, nil); got != nil {
		t.Errorf("expected nil for empty input, got %v", got)
	}
}

func TestMergeKeepsScannerRemediationAndDetection(t *testing.T) {
	port := 443
	fix := "Upgrade jQuery to 3.5.0 or later."
	watch := "Alert on requests for the old library path."
	withFix := model.Finding{
		Title: "Vulnerable JavaScript dependency", Severity: model.SeverityLow,
		Target:      model.Target{Host: "web.example.com", Port: &port},
		Evidence:    []model.Evidence{{SourceTool: model.ToolBurp, Reference: "a"}},
		Remediation: &fix,
	}
	withDetection := model.Finding{
		Title: "Vulnerable JavaScript dependency", Severity: model.SeverityLow,
		Target:    model.Target{Host: "web.example.com", Port: &port},
		Evidence:  []model.Evidence{{SourceTool: model.ToolNuclei, Reference: "b"}},
		Detection: &watch,
	}
	for _, order := range [][]model.Finding{{withFix, withDetection}, {withDetection, withFix}} {
		got := Merge(order, nil)
		if len(got) != 1 {
			t.Fatalf("expected one merged finding, got %d", len(got))
		}
		if got[0].Remediation == nil || *got[0].Remediation != fix {
			t.Errorf("remediation lost: %v", got[0].Remediation)
		}
		if got[0].Detection == nil || *got[0].Detection != watch {
			t.Errorf("detection lost: %v", got[0].Detection)
		}
	}
}

func TestMergeKeepsGuidanceOnSingleFindings(t *testing.T) {
	fix := "Set HttpOnly."
	got := Merge([]model.Finding{{
		Title: "Cookie without HttpOnly flag set", Severity: model.SeverityLow,
		Target:      model.Target{Host: "web.example.com"},
		Evidence:    []model.Evidence{{SourceTool: model.ToolBurp, Reference: "c"}},
		Remediation: &fix,
	}}, nil)
	if got[0].Remediation == nil || *got[0].Remediation != fix {
		t.Errorf("remediation lost on an unmerged finding: %v", got[0].Remediation)
	}
}

// Burp and ZAP both flag the old jQuery under different names. The shared CVEs on
// the same host make it one finding, with ZAP's higher severity and both tools' evidence.
func TestMergeBurpAndZAPOnSharedCVE(t *testing.T) {
	burp, err := ingest.ParseBurp("../../testdata/burp-sample.xml")
	if err != nil {
		t.Fatal(err)
	}
	zap, err := ingest.ParseZAP("../../testdata/zap-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	all := append(append([]model.Finding{}, burp.Findings...), zap.Findings...)
	merged := Merge(all, burp.HostAliases)
	if len(merged) != len(all)-1 {
		t.Fatalf("expected exactly one merge, got %d findings from %d", len(merged), len(all))
	}
	for _, f := range merged {
		if len(f.CVEIDs) == 0 {
			continue
		}
		if f.Severity != model.SeverityMedium || len(f.Evidence) != 2 {
			t.Errorf("merged jQuery finding = %s, %d evidence", f.Severity, len(f.Evidence))
		}
		if f.Evidence[0].SourceTool == f.Evidence[1].SourceTool {
			t.Errorf("evidence should come from both tools: %+v", f.Evidence)
		}
	}
}
