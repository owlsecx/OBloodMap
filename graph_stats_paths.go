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
		edgeCount[edgeKey(e.EdgeType)]++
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
	sort.Slice(nl, func(i, j int) bool { return nl[i].v > nl[j].v || nl[i].v == nl[j].v && nl[i].k < nl[j].k })
	for _, e := range nl {
		nrows = append(nrows, []string{e.k, strconv.Itoa(e.v)})
	}
	r.SetTable([]string{"Node type", "Count"}, nrows)
	// edge-type body
	var el []kv
	for k, v := range edgeCount {
		el = append(el, kv{k, v})
	}
	sort.Slice(el, func(i, j int) bool { return el[i].v > el[j].v || el[i].v == el[j].v && el[i].k < el[j].k })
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
	starts, note := startPrincipals(g)
	hv := findHighValueTargets(g)
	paths := rankPathsToTargets(g, starts, hv)
	r := newReport("Attack Paths", src)
	r.Add("Start principals", strconv.Itoa(len(starts)))
	r.Add("High-value targets", strconv.Itoa(len(hv)))
	r.AddHL("Paths found", strconv.Itoa(len(paths)))
	r.Paths = pathViews(g, paths)
	addSkipped(r, g)
	var rows [][]string
	for i, p := range paths {
		sev := pathSeverity(p.Hops)
		if sevRank(sev) >= 4 {
			r.exitCode = 3
		}
		if i < CFG.Rows {
			rows = append(rows, []string{strconv.Itoa(i + 1), trunc(nodeName(g, p.From), 32), trunc(nodeName(g, p.To), 32), strconv.Itoa(p.Hops), color(sev, sevColor(sev))})
		}
	}
	r.SetTable([]string{"#", "From", "To (high-value)", "Hops", "Risk"}, rows)
	if len(paths) > len(rows) {
		r.Note(fmt.Sprintf("Showing the first %d of %d paths (see Settings → Rows in tables).", len(rows), len(paths)))
	}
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
		r.Note("No path from a start principal to a high-value target in this file.")
	}
	if note != "" {
		r.Note(note)
	}
	return r
}
