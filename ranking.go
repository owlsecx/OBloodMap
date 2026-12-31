package main

import (
	"fmt"
	"sort"
	"strings"
)

// shortUpper turns "Domain Admins@CORP.LOCAL" or "CORP\Domain Admins" into "DOMAIN ADMINS".
func shortUpper(name string) string {
	u := strings.ToUpper(strings.TrimSpace(name))
	if i := strings.LastIndex(u, `\`); i >= 0 {
		u = u[i+1:]
	}
	if i := strings.Index(u, "@"); i >= 0 {
		u = u[:i]
	}
	return u
}

// bareSID drops the domain that BloodHound puts before well-known SIDs.
func bareSID(id string) string {
	if i := strings.Index(id, "S-1-"); i > 0 {
		return id[i:]
	}
	return id
}

func isHighValueName(name string) bool {
	u := shortUpper(name)
	switch u {
	case "DOMAIN ADMINS", "ENTERPRISE ADMINS", "SCHEMA ADMINS",
		"ADMINISTRATORS", "ACCOUNT OPERATORS", "BACKUP OPERATORS", "SERVER OPERATORS",
		"PRINT OPERATORS", "DNSADMINS", "GROUP POLICY CREATOR OWNERS",
		"EXCHANGE TRUSTED SUBSYSTEM", "ORGANIZATION MANAGEMENT", "KRBTGT",
		"DOMAIN CONTROLLERS":
		return true
	}
	if strings.HasSuffix(u, "-DA") {
		return true
	}
	if rid, ok := sidRID(bareSID(name)); ok && isPrivilegedRID(rid) {
		return true
	}
	return false
}

// isExpectedAdmin tells whether a principal holds full rights by design, so
// its ACEs are not findings.
func isExpectedAdmin(g *bhGraph, id string) bool {
	name := ""
	if n, ok := g.Nodes[id]; ok {
		name = n.Name
	}
	switch shortUpper(name) {
	case "DOMAIN ADMINS", "ENTERPRISE ADMINS", "SCHEMA ADMINS", "ADMINISTRATORS",
		"DOMAIN CONTROLLERS", "ENTERPRISE DOMAIN CONTROLLERS", "KEY ADMINS",
		"ENTERPRISE KEY ADMINS", "SYSTEM", "LOCAL SYSTEM", "CREATOR OWNER", "SELF",
		"ENTERPRISE READ-ONLY DOMAIN CONTROLLERS":
		return true
	}
	sid := bareSID(id)
	switch sid {
	case "S-1-5-18", "S-1-5-9", "S-1-5-10", "S-1-3-0", "S-1-5-32-544":
		return true
	}
	if rid, ok := sidRID(sid); ok && strings.HasPrefix(sid, "S-1-5-21-") {
		switch rid {
		case 498, 500, 512, 516, 518, 519, 526, 527:
			return true
		}
	}
	return false
}

func isHighValue(id string, n *bhNode) bool {
	return n.HighValue || n.AdminCount || strings.EqualFold(n.Label, "Domain") ||
		isHighValueName(n.Name) || isHighValueName(id)
}

func findHighValueTargets(g *bhGraph) []string {
	var out []string
	for id, n := range g.Nodes {
		if isHighValue(id, n) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

const maxStarts = 25

// startPrincipals returns where attack paths begin: the owned nodes or, when
// none is marked, the ordinary users closest to a high-value target.
func startPrincipals(g *bhGraph) (starts []string, note string) {
	if owned := findOwnedPrincipals(g); len(owned) > 0 {
		return owned, ""
	}
	labels := false
	for _, n := range g.Nodes {
		if strings.EqualFold(n.Label, "User") {
			labels = true
			break
		}
	}
	for id, n := range g.Nodes {
		if (strings.EqualFold(n.Label, "User") || (n.Label == "" && !labels)) && !n.Disabled && !isHighValue(id, n) {
			starts = append(starts, id)
		}
	}
	cost := g.G.costToTargets(findHighValueTargets(g))
	sort.Slice(starts, func(i, j int) bool {
		a, okA := cost[starts[i]]
		b, okB := cost[starts[j]]
		if okA != okB {
			return okA
		}
		if a != b {
			return a < b
		}
		return starts[i] < starts[j]
	})
	total := len(starts)
	if total > maxStarts {
		starts = starts[:maxStarts]
	}
	return starts, fmt.Sprintf("No node is marked as owned — started from the %d ordinary user(s) closest to a high-value target, out of %d.", len(starts), total)
}

func nodeName(g *bhGraph, id string) string {
	if n, ok := g.Nodes[id]; ok && n.Name != "" {
		return n.Name
	}
	return id
}

func pathSeverity(hops int) string {
	switch {
	case hops <= 2:
		return SevCritical
	case hops <= 4:
		return SevHigh
	}
	return SevMedium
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

// rankPathsToTargets finds the cheapest path from every start to every target.
// A path ends at the first high-value node it reaches.
func rankPathsToTargets(g *bhGraph, starts []string, targets []string) []attackPath {
	stop := map[string]bool{}
	for _, t := range targets {
		stop[t] = true
	}
	var paths []attackPath
	for _, src := range starts {
		dist, prev := g.G.explore(src, stop, nil)
		for _, dst := range targets {
			cost, ok := dist[dst]
			if !ok || src == dst {
				continue
			}
			nodes, labels := tracePath(prev, src, dst)
			paths = append(paths, attackPath{From: src, To: dst, Nodes: nodes, Labels: labels, Cost: cost, Hops: len(labels)})
		}
	}
	sort.SliceStable(paths, func(i, j int) bool {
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
