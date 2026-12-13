package ingest

import (
	"testing"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
)

func findByTemplate(fs []model.Finding, tmpl string) *model.Finding {
	for i := range fs {
		for _, e := range fs[i].Evidence {
			if e.Reference == tmpl {
				return &fs[i]
			}
		}
	}
	return nil
}

func TestParseNucleiCount(t *testing.T) {
	fs, err := ParseNuclei("../../testdata/nuclei-sample.jsonl")
	if err != nil {
		t.Fatalf("ParseNuclei: %v", err)
	}
	if len(fs) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(fs))
	}
}

func TestParseNucleiCriticalIsFullyMapped(t *testing.T) {
	fs, _ := ParseNuclei("../../testdata/nuclei-sample.jsonl")
	f := findByTemplate(fs, "CVE-2021-41773")
	if f == nil {
		t.Fatal("missing CVE-2021-41773 finding")
	}
	if f.Severity != model.SeverityCritical {
		t.Errorf("expected critical, got %s", f.Severity)
	}
	if f.CVSSScore == nil || *f.CVSSScore != 9.8 {
		t.Errorf("expected cvss 9.8, got %v", f.CVSSScore)
	}
	if len(f.CVEIDs) != 1 || f.CVEIDs[0] != "CVE-2021-41773" {
		t.Errorf("expected [CVE-2021-41773], got %v", f.CVEIDs)
	}
	if f.Target.Host != "web.example.com" || f.Target.Port == nil || *f.Target.Port != 443 {
		t.Errorf("expected web.example.com:443, got %s:%v", f.Target.Host, f.Target.Port)
	}
}

func TestParseNucleiTagsStringFallback(t *testing.T) {
	fs, _ := ParseNuclei("../../testdata/nuclei-sample.jsonl")
	f := findByTemplate(fs, "mysql-native-password")
	if f == nil {
		t.Fatal("missing mysql finding")
	}
	// tags came in as the comma-separated string "network,mysql".
	if len(f.Tags) != 2 {
		t.Errorf("expected 2 tags from string fallback, got %v", f.Tags)
	}
	if f.Target.Host != "10.10.10.6" || f.Target.Port == nil || *f.Target.Port != 3306 {
		t.Errorf("expected 10.10.10.6:3306, got %s:%v", f.Target.Host, f.Target.Port)
	}
}
