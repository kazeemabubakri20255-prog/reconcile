// Package ingest reads machine-readable scanner output (Nmap XML, Nuclei JSON,
// Burp Suite issues XML, ZAP Traditional JSON) and normalizes every result into the shared model.Finding shape.
package ingest

import (
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
)

// ScanResult is what one parsed scan file yields: the findings, plus any host
// identity links observed in the file (hostname <-> IP). The dedupe step uses
// those links to recognize that two findings target the same host even when
// one names it by hostname and the other by IP.
type ScanResult struct {
	Findings    []model.Finding
	HostAliases [][2]string
}

// ptr returns a pointer to v. Handy for the many optional (nullable) fields in
// a Finding without declaring a local variable each time.
func ptr[T any](v T) *T { return &v }

// hostPortFromURL pulls a host and best-effort port out of the many address
// shapes scanners emit: "https://x", "x:443", or just "x".
func hostPortFromURL(raw string) (string, *int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}

	// With a scheme (http://, https://) url.Parse gives us host + port.
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			host := u.Hostname()
			if p := u.Port(); p != "" {
				if n, err := strconv.Atoi(p); err == nil {
					return host, &n
				}
			}
			switch u.Scheme {
			case "https":
				return host, ptr(443)
			case "http":
				return host, ptr(80)
			}
			return host, nil
		}
	}

	// Bare host:port, common in Nuclei network/ssl results.
	if h, p, err := net.SplitHostPort(raw); err == nil {
		if n, err := strconv.Atoi(p); err == nil {
			return h, &n
		}
		return h, nil
	}

	// Just a host.
	return raw, nil
}

// dedupeStrings removes duplicate entries while preserving order.
func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
