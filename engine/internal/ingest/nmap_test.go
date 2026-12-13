package ingest

import (
	"testing"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
)

func findByPort(fs []model.Finding, host string, port int) *model.Finding {
	for i := range fs {
		if fs[i].Target.Host == host && fs[i].Target.Port != nil && *fs[i].Target.Port == port {
			return &fs[i]
		}
	}
	return nil
}

func TestParseNmapOpenPortsOnly(t *testing.T) {
	fs, err := ParseNmap("../../testdata/nmap-sample.xml")
	if err != nil {
		t.Fatalf("ParseNmap: %v", err)
	}
	// 3 open ports on .5, 1 open on .6; the one closed port is skipped.
	if len(fs) != 4 {
		t.Fatalf("expected 4 findings (closed port skipped), got %d", len(fs))
	}
}

func TestParseNmapCVEExtractionAndSeverity(t *testing.T) {
	fs, _ := ParseNmap("../../testdata/nmap-sample.xml")
	https := findByPort(fs, "10.10.10.5", 443)
	if https == nil {
		t.Fatal("no finding for 10.10.10.5:443")
	}
	if https.Severity != model.SeverityMedium {
		t.Errorf("expected medium severity from vulners script, got %s", https.Severity)
	}
	want := map[string]bool{"CVE-2021-41773": false, "CVE-2021-42013": false}
	for _, c := range https.CVEIDs {
		if _, ok := want[c]; ok {
			want[c] = true
		}
	}
	for c, seen := range want {
		if !seen {
			t.Errorf("expected CVE %s extracted from script output, missing", c)
		}
	}
}

func TestParseNmapPlainPortIsInfo(t *testing.T) {
	fs, _ := ParseNmap("../../testdata/nmap-sample.xml")
	ssh := findByPort(fs, "10.10.10.5", 22)
	if ssh == nil {
		t.Fatal("no ssh finding")
	}
	if ssh.Target.Service == nil || *ssh.Target.Service != "ssh" {
		t.Errorf("expected service ssh, got %v", ssh.Target.Service)
	}
	if ssh.Severity != model.SeverityInfo {
		t.Errorf("expected info severity for a plain open port, got %s", ssh.Severity)
	}
}
