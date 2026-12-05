package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func statsReport(g *bhGraph, src string) *Report {
	r := newReport("Graph Statistics", src)
	r.AddHL("Nodes", strconv.Itoa(len(g.Nodes)))
	r.AddHL("Edges", strconv.Itoa(len(g.Edges)))
	labelCount := map[string]int{}
	for _, n := range g.Nodes {
		l := n.Label
		if l == "" {
			l = "(unlabeled)"
		}
		labelCount[l]++
	}
	edgeCount := map[string]int{}
	acl := 0
	for _, e := range g.Edges {
		edgeCount[strings.ToUpper(e.EdgeType)]++
		if e.IsACL {
			acl++
		}
	}
	r.Add("ACL edges", strconv.Itoa(acl))
	r.Add("High-value targets", strconv.Itoa(len(findHighValueTargets(g))))
	// node-type table
	var nrows [][]string
	type kv struct {
		k string
		v int
	}
	var nl []kv
	for k, v := range labelCount {
		nl = append(nl, kv{k, v})
	}
	sort.SliceStable(nl, func(i, j int) bool { return nl[i].v > nl[j].v })
	for _, e := range nl {
		nrows = append(nrows, []string{e.k, strconv.Itoa(e.v)})
	}
	r.SetTable([]string{"Node type", "Count"}, nrows)
	// edge-type body
	var el []kv
	for k, v := range edgeCount {
		el = append(el, kv{k, v})
	}
	sort.SliceStable(el, func(i, j int) bool { return el[i].v > el[j].v })
	var b strings.Builder
	b.WriteString("Edge types:\n")
	for i, e := range el {
		if i >= 40 {
			break
		}
		fmt.Fprintf(&b, "  %-24s %d\n", e.k, e.v)
	}
	r.Body = b.String()
	return r
}

func pathsReport(g *bhGraph, src string) *Report {
	owned := findOwnedPrincipals(g)
	if len(owned) == 0 {
		for id, n := range g.Nodes {
			lbl := strings.ToLower(n.Label)
			if (lbl == "user" || lbl == "") && !n.HighValue && !isHighValueName(n.Name) {
				owned = append(owned, id)
			}
		}
		sort.Strings(owned)
		if len(owned) > 10 {
			owned = owned[:10]
		}
	}
	hv := findHighValueTargets(g)
	paths := rankPathsToTargets(g, owned, hv, 2)
	r := newReport("Attack Paths", src)
	r.Add("Owned / start principals", strconv.Itoa(len(owned)))
	r.Add("High-value targets", strconv.Itoa(len(hv)))
	r.AddHL("Paths found", strconv.Itoa(len(paths)))
	var rows [][]string
	for i, p := range paths {
		if i >= CFG.Rows {
			break
		}
		fromName, toName := p.From, p.To
		if nn, ok := g.Nodes[p.From]; ok && nn.Name != "" {
			fromName = nn.Name
		}
		if nn, ok := g.Nodes[p.To]; ok && nn.Name != "" {
			toName = nn.Name
		}
		sev := "MEDIUM"
		if p.Hops <= 2 {
			sev = "CRITICAL"
		} else if p.Hops <= 4 {
			sev = "HIGH"
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), trunc(fromName, 24), trunc(toName, 24), strconv.Itoa(p.Hops), color(sev, sevColor(sev))})
	}
	r.SetTable([]string{"#", "From", "To (high-value)", "Hops", "Risk"}, rows)
	if len(paths) > 0 {
		var b strings.Builder
		for i, p := range paths {
			if i >= 10 {
				break
			}
			b.WriteString(pathRender(p, g) + "\n")
		}
		r.Body = b.String()
	} else {
		r.Note("No path from a start principal to a high-value target — or no owned/HVT nodes are marked.")
	}
	return r
}
