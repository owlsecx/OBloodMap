package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func toReport(res bhResult, src, kind string, g *bhGraph) *Report {
	r := newReport("AD Attack-Path Analysis", src)
	r.Add("Format", kind)
	r.AddHL("Nodes / Edges", fmt.Sprintf("%d / %d", len(g.Nodes), len(g.Edges)))
	for k, v := range res.Stats {
		r.Add(strings.ReplaceAll(k, "_", " "), v)
	}
	for _, f := range res.Findings {
		r.AddFinding(Finding{ID: f.ID, Severity: f.Severity, Title: f.Title, Subject: f.Category,
			Description: f.Detail, Evidence: f.Evidence, ATTCK: f.Mitre, Remediation: f.Remediation, Reference: f.Ref})
	}
	for _, n := range res.Notes {
		r.Note(n)
	}
	addChokePoints(r, g)
	return r
}

func addChokePoints(r *Report, g *bhGraph) {
	owned := findOwnedPrincipals(g)
	if len(owned) == 0 {
		for id, n := range g.Nodes {
			lbl := strings.ToLower(n.Label)
			if (lbl == "user" || lbl == "") && !n.HighValue && !isHighValueName(n.Name) {
				owned = append(owned, id)
			}
		}
		sort.Strings(owned)
		if len(owned) > 25 {
			owned = owned[:25]
		}
	}
	hv := findHighValueTargets(g)
	paths := rankPathsToTargets(g, owned, hv, 1)
	if len(paths) == 0 {
		return
	}
	type edgeKey struct{ from, to, label string }
	count := map[edgeKey]int{}
	for _, p := range paths {
		for i := 0; i+1 < len(p.Nodes); i++ {
			lbl := ""
			if i < len(p.Labels) {
				lbl = p.Labels[i]
			}
			count[edgeKey{p.Nodes[i], p.Nodes[i+1], lbl}]++
		}
	}
	type chk struct {
		k edgeKey
		n int
	}
	var chokes []chk
	for k, n := range count {
		chokes = append(chokes, chk{k, n})
	}
	sort.SliceStable(chokes, func(i, j int) bool { return chokes[i].n > chokes[j].n })
	total := len(paths)
	r.AddHL("Attack paths (owned→HVT)", strconv.Itoa(total))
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
		name := func(id string) string {
			if nn, ok := g.Nodes[id]; ok && nn.Name != "" {
				return nn.Name
			}
			return id
		}
		r.AddFinding(Finding{
			ID: "BH-CHOKE", Severity: sev, Title: "Choke-point edge on " + strconv.Itoa(c.n) + " attack paths",
			Subject: name(c.k.from) + " -[" + c.k.label + "]-> " + name(c.k.to),
			Description: fmt.Sprintf("Removing this %s edge breaks %d of %d (%d%%) owned→high-value attack paths — the single highest-leverage fix.",
				c.k.label, c.n, total, pct),
			ATTCK: []string{"TA0008"}, Remediation: "Remove this ACE / membership first; re-run to confirm the paths collapse.",
		})
	}
	if shown == 0 {
		r.Note("No shared choke-point edge — attack paths are diverse; remediate the highest-severity ACLs individually.")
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
