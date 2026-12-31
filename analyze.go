package main

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

func toReport(res bhResult, src, kind string, g *bhGraph) *Report {
	r := newReport("AD Attack-Path Analysis", src)
	r.Add("Format", kind)
	r.AddHL("Nodes / Edges", fmt.Sprintf("%d / %d", len(g.Nodes), len(g.Edges)))
	for _, k := range slices.Sorted(maps.Keys(res.Stats)) {
		r.Add(strings.ReplaceAll(k, "_", " "), res.Stats[k])
	}
	for _, f := range res.Findings {
		r.AddFinding(Finding{ID: f.ID, Severity: f.Severity, Title: f.Title, Subject: f.Category,
			Description: f.Detail, Evidence: f.Evidence, ATTCK: f.Mitre, Remediation: f.Remediation, Reference: f.Ref})
	}
	for _, n := range res.Notes {
		r.Note(n)
	}
	addSkipped(r, g)
	addChokePoints(r, g)
	return r
}

func addSkipped(r *Report, g *bhGraph) {
	for _, s := range g.Skipped {
		r.Note("Not read — " + s)
	}
}

// addChokePoints finds edges whose removal really cuts paths: every candidate
// is taken out of the graph and the targets are searched again.
func addChokePoints(r *Report, g *bhGraph) {
	starts, _ := startPrincipals(g)
	hv := findHighValueTargets(g)
	paths := rankPathsToTargets(g, starts, hv)
	if len(paths) == 0 {
		return
	}
	type edgeRef struct{ from, to, label string }
	count := map[edgeRef]int{}
	for _, p := range paths {
		for i, label := range p.Labels {
			count[edgeRef{p.Nodes[i], p.Nodes[i+1], label}]++
		}
	}
	type chk struct {
		k edgeRef
		n int
	}
	var chokes []chk
	for k, n := range count {
		if n >= 2 {
			chokes = append(chokes, chk{k, n})
		}
	}
	order := func(i, j int) bool {
		a, b := chokes[i], chokes[j]
		if a.n != b.n {
			return a.n > b.n
		}
		return a.k.from+"\x00"+a.k.to+"\x00"+a.k.label < b.k.from+"\x00"+b.k.to+"\x00"+b.k.label
	}
	sort.Slice(chokes, order)
	if len(chokes) > 40 {
		chokes = chokes[:40]
	}
	stop := map[string]bool{}
	for _, t := range hv {
		stop[t] = true
	}
	for i := range chokes {
		k := chokes[i].k
		left := 0
		for _, src := range starts {
			dist, _ := g.G.explore(src, stop, func(from string, e GraphEdge) bool {
				return from == k.from && e.To == k.to && e.Label == k.label
			})
			for _, dst := range hv {
				if _, ok := dist[dst]; ok && dst != src {
					left++
				}
			}
		}
		chokes[i].n = len(paths) - left
	}
	sort.Slice(chokes, order)
	total := len(paths)
	r.AddHL("Attack paths (start→HVT)", strconv.Itoa(total))
	r.Paths = pathViews(g, paths)
	shown := 0
	for _, c := range chokes {
		if c.n < 2 || shown >= 5 {
			break
		}
		shown++
		pct := c.n * 100 / total
		sev := SevMedium
		if pct >= 60 {
			sev = SevHigh
		}
		if pct >= 85 {
			sev = SevCritical
		}
		r.AddFinding(Finding{
			ID: "BH-CHOKE", Severity: sev, Title: "Choke-point edge on " + strconv.Itoa(c.n) + " attack paths",
			Subject: nodeName(g, c.k.from) + " -[" + c.k.label + "]-> " + nodeName(g, c.k.to),
			Description: fmt.Sprintf("Removing this %s edge breaks %d of %d (%d%%) attack paths to high-value targets, with no detour left.",
				c.k.label, c.n, total, pct),
			ATTCK: []string{"TA0008"}, Remediation: "Remove this ACE / membership first; re-run to confirm the paths collapse.",
		})
	}
	if shown == 0 {
		r.Note("No single edge breaks several attack paths — remediate the highest-severity ACLs individually.")
	}
}

func runAnalyze(path string) (*Report, error) {
	g, kind, err := loadGraph(path)
	if err != nil {
		return nil, err
	}
	res := analyzeBloodMap(g, filepath.Base(path))
	return toReport(res, path, kind, g), nil
}
