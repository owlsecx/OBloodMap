package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

var cache struct {
	g    *bhGraph
	kind string
	src  string
}

func loadInto() (*bhGraph, string, bool) {
	section("Input")
	if cache.g != nil {
		hintMsg("Loaded: " + cache.src + " — Enter to reuse")
		p := cleanPath(ask("BloodHound .json / .zip / folder, or edge .csv"))
		if p == "" {
			return cache.g, cache.src, true
		}
		g, kind, err := loadGraph(p)
		if !handleErr(err) {
			return nil, "", false
		}
		cache.g, cache.kind, cache.src = g, kind, p
		return g, p, true
	}
	p := askInput("BloodHound .json / .zip / folder, or edge .csv")
	g, kind, err := loadGraph(p)
	if !handleErr(err) {
		return nil, "", false
	}
	cache.g, cache.kind, cache.src = g, kind, p
	okMsg(fmt.Sprintf("Loaded %d nodes, %d edges (%s)", len(g.Nodes), len(g.Edges), kind))
	return g, p, true
}

func moduleAnalyze(ctx context.Context) {
	printHeader("Analyze AD Attack Paths")
	hintMsg("Feed a BloodHound export (JSON) or a source,edge,target CSV.")
	g, src, ok := loadInto()
	if !ok {
		return
	}
	res := analyzeBloodMap(g, filepath.Base(src))
	finishReport(toReport(res, src, cache.kind, g))
}

func modulePaths(ctx context.Context) {
	printHeader("Shortest Attack Paths")
	g, src, ok := loadInto()
	if !ok {
		return
	}
	r := pathsReport(g, src)
	r.Print()
	r.SkipPrint = true
	finishReport(r)
}

func moduleWhatIf(ctx context.Context) {
	printHeader("What If — Cut an Edge")
	hintMsg("Tries the export without an edge and shows which attack paths really break.")
	g, src, ok := loadInto()
	if !ok {
		return
	}
	starts, _ := startPrincipals(g)
	paths := rankPathsToTargets(g, starts, findHighValueTargets(g))
	if len(paths) == 0 {
		okMsg("No attack path in this export, nothing to cut.")
		return
	}
	section("Edges on the shortest paths")
	seen := map[string]bool{}
	var choices []string
	for _, p := range paths {
		for i, l := range p.Labels {
			c := nodeName(g, p.Nodes[i]) + "," + l + "," + nodeName(g, p.Nodes[i+1])
			if !seen[c] && len(choices) < 20 {
				seen[c] = true
				choices = append(choices, c)
				fmt.Printf("  %s  %s\n", color(fmt.Sprintf("[%2d]", len(choices)), cGreen), strings.ReplaceAll(c, ",", "  ─  "))
			}
		}
	}
	fmt.Println()
	var rules []cutRule
	for _, part := range strings.Split(askRequired("Numbers to cut (1,3) or SOURCE,EDGE,TARGET"), ";") {
		numbers := strings.Split(part, ",")
		n, err := strconv.Atoi(strings.TrimSpace(numbers[0]))
		if err != nil {
			rule, err := parseCut(part)
			if !handleErr(err) {
				return
			}
			rules = append(rules, rule)
			continue
		}
		for i := range numbers {
			if n, err = strconv.Atoi(strings.TrimSpace(numbers[i])); err != nil || n < 1 || n > len(choices) {
				errMsg("Not in the list: " + strings.TrimSpace(numbers[i]))
				return
			}
			rule, _ := parseCut(choices[n-1])
			rules = append(rules, rule)
		}
	}
	r, err := whatIfReport(g, src, rules)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleCompare(ctx context.Context) {
	printHeader("Compare Two Exports")
	hintMsg("Two collections of the same domain: new rights, newly exposed users, what was fixed.")
	oldSrc := askInput("Older export")
	newSrc := askInput("Newer export")
	old, _, err := loadGraph(oldSrc)
	if !handleErr(err) {
		return
	}
	now, _, err := loadGraph(newSrc)
	if !handleErr(err) {
		return
	}
	finishReport(compareReport(old, now, oldSrc, newSrc))
}

func moduleStats(ctx context.Context) {
	printHeader("Graph Statistics")
	g, src, ok := loadInto()
	if !ok {
		return
	}
	r := statsReport(g, src)
	finishReport(r)
}

func moduleCatalog(ctx context.Context) {
	printHeader("Edge-Abuse Catalog")
	finishReport(catalogReport())
}

func moduleDemo(ctx context.Context) {
	printHeader("Generate Demo Graph")
	data := demoGraph()
	p := saveToLocation(data, "bloodmap_demo.json")
	if p == "" {
		return
	}
	logResult("Generate Demo", p, "demo BloodHound graph")
	if askYN("Analyze it now?", true) {
		g, kind, err := loadGraph(p)
		if !handleErr(err) {
			return
		}
		cache.g, cache.kind, cache.src = g, kind, p
		finishReport(toReport(analyzeBloodMap(g, filepath.Base(p)), p, kind, g))
	}
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Analyze", "Findings + grade from a BloodHound export", moduleAnalyze},
		{"2", cGreen, "Attack Paths", "Rank shortest paths to high-value targets", modulePaths},
		{"3", cCyan, "Graph Stats", "Node/edge breakdown", moduleStats},
		{"4", cCyan, "Edge Catalog", "Abuse reference for BloodHound edges", moduleCatalog},
		{"5", cMagenta, "Generate Demo", "Sample graph for testing", moduleDemo},
		{"6", cGreen, "What If", "Cut an edge and see which paths really break", moduleWhatIf},
		{"7", cGreen, "Compare", "What changed between two exports", moduleCompare},
		{"S", cYellow, "Settings", "Rows", moduleSettings},
		{"H", cYellow, "History", "View & search past analyses", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("WHAT IT DOES")
	h.Rows("Offline, read-only analysis of a BloodHound export you already collected.",
		"It finds the shortest attack paths to Domain Admins / DCs and the dangerous",
		"ACLs that enable them, so you can fix them. It does not touch any live AD.")
	h.End()
	h.Hdr("INPUT")
	h.Rows("BloodHound JSON:  {\"nodes\":[{object_id,name,label,highvalue,owned}],",
		"                   \"edges\":[{source,target,type}]}   (or {\"data\":[…]})",
		"SharpHound:       the .zip as collected, or a folder with its .json files",
		"Edge CSV:         source,edge,target   (one relationship per line)")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OBloodMap --help",
		"OBloodMap --analyze export.json --json     (exit 3 on CRIT/HIGH)",
		"OBloodMap --paths export.json              OBloodMap --stats export.json",
		"OBloodMap --catalog                        OBloodMap --demo graph.json",
		"OBloodMap export.zip -o report.html        OBloodMap --compare old.zip new.zip",
		"OBloodMap --cut \"HELPDESK,GenericAll,IT-ADMINS\" export.json")
	h.End()
}
