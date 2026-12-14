// Package dedupe merges findings that describe the same issue, even when
// different tools reported them under different host identities and severities.
//
// The matching is deliberately precise, not aggressive. Two findings are
// merged only when they sit on the same (canonicalized) host AND either:
//
//   - they share at least one CVE, or
//   - they are the identical check (same normalized title on the same port).
//
// It does NOT merge two different issues merely because they share a host and
// port — doing so would hide findings, which is the opposite of the goal.
package dedupe

import (
	"strconv"
	"strings"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
)

// Merge collapses duplicate findings into one each, unioning their evidence,
// CVEs, CWEs and tags, keeping the highest severity, and preferring the
// richest enrichment. aliases are hostname<->IP links used to canonicalize
// hosts so the same machine under two names is treated as one.
func Merge(findings []model.Finding, aliases [][2]string) []model.Finding {
	if len(findings) == 0 {
		return nil
	}

	canon := canonicalHosts(findings, aliases)

	// Union-find over finding indices.
	ff := newUnionFind()
	for i := range findings {
		ff.find(strconv.Itoa(i))
	}

	// Rule 1: same canonical host + shared CVE.
	cveGroups := map[string][]int{}
	for i, f := range findings {
		ch := canon[f.Target.Host]
		for _, cve := range f.CVEIDs {
			k := ch + "|cve|" + strings.ToUpper(cve)
			cveGroups[k] = append(cveGroups[k], i)
		}
	}
	for _, g := range cveGroups {
		unionAll(ff, g)
	}

	// Rule 2: same canonical host + port + identical normalized title.
	sigGroups := map[string][]int{}
	for i, f := range findings {
		ch := canon[f.Target.Host]
		port := "-"
		if f.Target.Port != nil {
			port = strconv.Itoa(*f.Target.Port)
		}
		k := ch + "|sig|" + port + "|" + normalizeTitle(f.Title)
		sigGroups[k] = append(sigGroups[k], i)
	}
	for _, g := range sigGroups {
		unionAll(ff, g)
	}

	// Collect members by their group root.
	groups := map[string][]int{}
	for i := range findings {
		root := ff.find(strconv.Itoa(i))
		groups[root] = append(groups[root], i)
	}

	merged := make([]model.Finding, 0, len(groups))
	for _, members := range groups {
		merged = append(merged, mergeGroup(findings, members, canon))
	}
	return merged
}

func unionAll(uf *unionFind, group []int) {
	for i := 1; i < len(group); i++ {
		uf.union(strconv.Itoa(group[0]), strconv.Itoa(group[i]))
	}
}

// mergeGroup folds a set of duplicate findings into one.
func mergeGroup(findings []model.Finding, members []int, canon map[string]string) model.Finding {
	// Primary = richest member; its title/description lead the merged finding.
	primary := members[0]
	for _, m := range members[1:] {
		if richer(findings[m], findings[primary]) {
			primary = m
		}
	}
	p := findings[primary]

	// Target: start from primary (with canonical host), fill gaps from others.
	target := p.Target
	target.Host = canon[p.Target.Host]
	for _, m := range members {
		o := findings[m].Target
		if target.Port == nil && o.Port != nil {
			target.Port = o.Port
		}
		if target.Protocol == nil && o.Protocol != nil {
			target.Protocol = o.Protocol
		}
		if target.Service == nil && o.Service != nil {
			target.Service = o.Service
		}
		if target.URL == nil && o.URL != nil {
			target.URL = o.URL
		}
	}

	out := model.Finding{
		Title:       p.Title,
		Severity:    p.Severity,
		Target:      target,
		Description: p.Description,
		Remediation: p.Remediation,
		Detection:   p.Detection,
	}

	var cves, cwes, tags, techniques []string
	var evidence []model.Evidence
	seenEv := map[string]bool{}
	for _, m := range members {
		f := findings[m]
		if f.Severity.Rank() > out.Severity.Rank() {
			out.Severity = f.Severity
		}
		cves = append(cves, f.CVEIDs...)
		cwes = append(cwes, f.CWEIDs...)
		tags = append(tags, f.Tags...)
		techniques = append(techniques, f.AttackTechniques...)
		for _, e := range f.Evidence {
			key := string(e.SourceTool) + "|" + e.Reference
			if seenEv[key] {
				continue
			}
			seenEv[key] = true
			evidence = append(evidence, e)
		}
		// Keep scanner-supplied guidance: the primary's first, then any other member's.
		if out.Remediation == nil && f.Remediation != nil {
			out.Remediation = f.Remediation
		}
		if out.Detection == nil && f.Detection != nil {
			out.Detection = f.Detection
		}
		// Keep the highest CVSS and its vector.
		if f.CVSSScore != nil && (out.CVSSScore == nil || *f.CVSSScore > *out.CVSSScore) {
			out.CVSSScore = f.CVSSScore
			out.CVSSVector = f.CVSSVector
		}
	}

	out.Evidence = evidence
	out.CVEIDs = uniqueStrings(cves)
	out.CWEIDs = uniqueStrings(cwes)
	out.Tags = uniqueStrings(tags)
	out.AttackTechniques = uniqueStrings(techniques)
	out.ID = model.MakeID("merged", target.Host, normalizeTitle(out.Title))
	return out
}

// richer reports whether a should outrank b as the primary member: higher
// severity wins, then having a CVSS score, then more evidence, then a longer
// description.
func richer(a, b model.Finding) bool {
	if a.Severity.Rank() != b.Severity.Rank() {
		return a.Severity.Rank() > b.Severity.Rank()
	}
	if (a.CVSSScore != nil) != (b.CVSSScore != nil) {
		return a.CVSSScore != nil
	}
	if len(a.Evidence) != len(b.Evidence) {
		return len(a.Evidence) > len(b.Evidence)
	}
	return len(a.Description) > len(b.Description)
}

func normalizeTitle(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func uniqueStrings(in []string) []string {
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
