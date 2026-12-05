package main

import (
	"context"
	"fmt"
	"path/filepath"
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
		p := cleanPath(ask("BloodHound JSON / edge CSV"))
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
	p := askFile("BloodHound JSON / edge CSV path")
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
	r := catalogReport()
	r.Print()
	finishReport(r)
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
		"Edge CSV:         source,edge,target   (one relationship per line)")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OBloodMap --help",
		"OBloodMap --analyze export.json --json     (exit 3 on CRIT/HIGH)",
		"OBloodMap --paths export.json              OBloodMap --stats export.json",
		"OBloodMap --catalog                        OBloodMap --demo graph.json")
	h.End()
}
