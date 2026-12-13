package ingest

import (
	"encoding/xml"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
)

// The structs below mirror only the subset of Nmap's XML output (-oX) that
// Reconcile needs. Unlisted elements and attributes are ignored by the decoder.

type nmapRun struct {
	Hosts []nmapHost `xml:"host"`
}

type nmapHost struct {
	Status    nmapStatus     `xml:"status"`
	Addresses []nmapAddress  `xml:"address"`
	Hostnames []nmapHostname `xml:"hostnames>hostname"`
	Ports     []nmapPort     `xml:"ports>port"`
}

type nmapStatus struct {
	State string `xml:"state,attr"`
}

type nmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapHostname struct {
	Name string `xml:"name,attr"`
}

type nmapPort struct {
	Protocol string        `xml:"protocol,attr"`
	PortID   int           `xml:"portid,attr"`
	State    nmapPortState `xml:"state"`
	Service  nmapService   `xml:"service"`
	Scripts  []nmapScript  `xml:"script"`
}

type nmapPortState struct {
	State string `xml:"state,attr"`
}

type nmapService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
	Extra   string `xml:"extrainfo,attr"`
}

type nmapScript struct {
	ID     string `xml:"id,attr"`
	Output string `xml:"output,attr"`
}

// cveRe matches CVE identifiers inside free-text NSE script output.
var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)

// ParseNmap reads an Nmap XML file and returns one Finding per open port, plus
// the hostname<->IP links observed (so the dedupe step can unify hosts).
func ParseNmap(path string) (ScanResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ScanResult{}, fmt.Errorf("read nmap file: %w", err)
	}
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return ScanResult{}, fmt.Errorf("parse nmap xml: %w", err)
	}

	var res ScanResult
	for _, h := range run.Hosts {
		host := primaryAddress(h)
		if host == "" {
			continue
		}
		// Record every address<->hostname pair as a host-identity link.
		for _, a := range h.Addresses {
			for _, hn := range h.Hostnames {
				if a.Addr != "" && hn.Name != "" {
					res.HostAliases = append(res.HostAliases, [2]string{a.Addr, hn.Name})
				}
			}
		}
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue // discovery tools report closed/filtered too; we skip them
			}
			res.Findings = append(res.Findings, nmapPortFinding(host, p))
		}
	}
	return res, nil
}

// primaryAddress prefers an IP address, then any address, then a hostname.
func primaryAddress(h nmapHost) string {
	for _, a := range h.Addresses {
		if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
			return a.Addr
		}
	}
	if len(h.Addresses) > 0 {
		return h.Addresses[0].Addr
	}
	if len(h.Hostnames) > 0 {
		return h.Hostnames[0].Name
	}
	return ""
}

func nmapPortFinding(host string, p nmapPort) model.Finding {
	svc := p.Service.Name
	if svc == "" {
		svc = "unknown"
	}

	// Product/version become a human-readable detail string.
	var detailParts []string
	for _, s := range []string{p.Service.Product, p.Service.Version, p.Service.Extra} {
		if s != "" {
			detailParts = append(detailParts, s)
		}
	}
	detail := strings.Join(detailParts, " ")

	evidence := []model.Evidence{{SourceTool: model.ToolNmap, Reference: "port-scan"}}
	if detail != "" {
		evidence[0].Detail = ptr(detail)
	}

	// NSE scripts become extra evidence. Any CVE they name is captured, and a
	// script that reports a vuln bumps severity. Real scoring happens in Phase 4;
	// this is just a provisional lift so vuln scripts don't read as "info".
	var cves []string
	severity := model.SeverityInfo
	for _, s := range p.Scripts {
		evidence = append(evidence, model.Evidence{
			SourceTool: model.ToolNmap,
			Reference:  "script:" + s.ID,
			Detail:     ptr(strings.TrimSpace(s.Output)),
		})
		found := cveRe.FindAllString(s.Output, -1)
		cves = append(cves, found...)
		if len(found) > 0 || strings.Contains(strings.ToUpper(s.Output), "VULNERABLE") {
			severity = model.SeverityMedium
		}
	}

	port := p.PortID
	proto := p.Protocol
	return model.Finding{
		ID:       model.MakeID("nmap", host, strconv.Itoa(port), svc),
		Title:    fmt.Sprintf("Open %s service on %d/%s", svc, port, proto),
		Severity: severity,
		Target: model.Target{
			Host:     host,
			Port:     &port,
			Protocol: &proto,
			Service:  &svc,
		},
		Description: fmt.Sprintf("Nmap found an open %s service on port %d/%s of %s.", svc, port, proto, host),
		Evidence:    evidence,
		CVEIDs:      dedupeStrings(cves),
	}
}
