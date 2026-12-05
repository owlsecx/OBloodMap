package main

import (
	"sort"
	"strings"
)

func isHighValueName(name string) bool {
	u := strings.ToUpper(name)
	keys := []string{"DOMAIN ADMINS", "ENTERPRISE ADMINS", "SCHEMA ADMINS",
		"ADMINISTRATORS", "ACCOUNT OPERATORS", "BACKUP OPERATORS", "SERVER OPERATORS",
		"PRINT OPERATORS", "DNSADMINS", "GROUP POLICY CREATOR OWNERS",
		"EXCHANGE TRUSTED SUBSYSTEM", "ORGANIZATION MANAGEMENT", "KRBTGT",
		"-DA@", "DOMAIN CONTROLLER"}
	for _, k := range keys {
		if strings.Contains(u, k) {
			return true
		}
	}
	if rid, ok := sidRID(name); ok && isPrivilegedRID(rid) {
		return true
	}
	return false
}

func findHighValueTargets(g *bhGraph) []string {
	var out []string
	seen := map[string]bool{}
	for id, n := range g.Nodes {
		if n.HighValue || n.AdminCount || isHighValueName(n.Name) || isHighValueName(id) {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	// also match well-known group names appearing only as edge targets
	for _, e := range g.Edges {
		if isHighValueName(e.Target) && !seen[e.Target] {
			seen[e.Target] = true
			out = append(out, e.Target)
		}
	}
	sort.Strings(out)
	return out
}

func findOwnedPrincipals(g *bhGraph) []string {
	var out []string
	for id, n := range g.Nodes {
		if n.Owned {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

type attackPath struct {
	From   string
	To     string
	Nodes  []string
	Labels []string
	Cost   int
	Hops   int
}

func rankPathsToTargets(g *bhGraph, owned []string, targets []string, maxPerPair int) []attackPath {
	if maxPerPair <= 0 {
		maxPerPair = 1
	}
	var paths []attackPath
	for _, src := range owned {
		for _, dst := range targets {
			if src == dst {
				continue
			}
			nodes, labels, cost := g.G.ShortestPath(src, dst)
			if nodes == nil {
				continue
			}
			paths = append(paths, attackPath{From: src, To: dst, Nodes: nodes, Labels: labels, Cost: cost, Hops: len(labels)})
		}
	}
	sort.Slice(paths, func(i, j int) bool {
		if paths[i].Cost != paths[j].Cost {
			return paths[i].Cost < paths[j].Cost
		}
		return paths[i].Hops < paths[j].Hops
	})
	return paths
}

func pathRender(p attackPath, g *bhGraph) string {
	var parts []string
	for i, n := range p.Nodes {
		name := n
		if nn, ok := g.Nodes[n]; ok && nn.Name != "" {
			name = nn.Name
		}
		parts = append(parts, name)
		if i < len(p.Labels) {
			parts = append(parts, "-["+p.Labels[i]+"]->")
		}
	}
	return strings.Join(parts, " ")
}
