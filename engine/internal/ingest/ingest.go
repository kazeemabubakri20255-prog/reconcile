// Package ingest reads machine-readable scanner output (Nmap XML, Nuclei JSON)
// and normalizes every result into the shared model.Finding shape.
package ingest

import (
	"crypto/sha1"
	"encoding/hex"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// makeID builds a stable 12-hex identifier from the given parts. The same
// inputs always yield the same id, which the Phase 3 dedupe step relies on.
func makeID(parts ...string) string {
	h := sha1.Sum([]byte(strings.ToLower(strings.Join(parts, "|"))))
	return hex.EncodeToString(h[:])[:12]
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
