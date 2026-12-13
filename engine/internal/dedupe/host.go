package dedupe

import (
	"net"

	"github.com/kazeemabubakri20255-prog/reconcile/engine/internal/model"
)

// unionFind is a tiny disjoint-set structure over string keys, used both for
// host identities and for grouping findings.
type unionFind struct {
	parent map[string]string
}

func newUnionFind() *unionFind {
	return &unionFind{parent: make(map[string]string)}
}

func (u *unionFind) find(x string) string {
	if _, ok := u.parent[x]; !ok {
		u.parent[x] = x
		return x
	}
	root := x
	for u.parent[root] != root {
		root = u.parent[root]
	}
	// Path compression.
	for u.parent[x] != root {
		u.parent[x], x = root, u.parent[x]
	}
	return root
}

func (u *unionFind) union(a, b string) {
	ra, rb := u.find(a), u.find(b)
	if ra != rb {
		u.parent[ra] = rb
	}
}

// canonicalHosts maps every host identifier (from findings and from aliases)
// to a single chosen representative for its identity group. A hostname is
// preferred over an IP, then the shortest, then lexicographically first — so
// the merged report reads "web.example.com", not "10.10.10.5".
func canonicalHosts(findings []model.Finding, aliases [][2]string) map[string]string {
	uf := newUnionFind()
	for _, f := range findings {
		uf.find(f.Target.Host)
	}
	for _, a := range aliases {
		if a[0] != "" && a[1] != "" {
			uf.union(a[0], a[1])
		}
	}

	// Gather the members of each identity group.
	members := map[string][]string{}
	for id := range uf.parent {
		root := uf.find(id)
		members[root] = append(members[root], id)
	}

	// Choose a representative per group, then map every id to it.
	rep := map[string]string{}
	for root, ids := range members {
		rep[root] = chooseRep(ids)
	}
	canon := map[string]string{}
	for id := range uf.parent {
		canon[id] = rep[uf.find(id)]
	}
	return canon
}

func chooseRep(ids []string) string {
	best := ids[0]
	for _, s := range ids[1:] {
		if betterRep(s, best) {
			best = s
		}
	}
	return best
}

// betterRep reports whether a is a better representative than b.
func betterRep(a, b string) bool {
	aip, bip := isIP(a), isIP(b)
	if aip != bip {
		return !aip // prefer the hostname
	}
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return a < b
}

func isIP(s string) bool {
	return net.ParseIP(s) != nil
}
