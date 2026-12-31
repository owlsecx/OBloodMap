package main

import (
	"fmt"
	"html"
	"strconv"
	"strings"
)

// pathView is one attack path with readable names.
type pathView struct {
	Nodes []string `json:"nodes"`
	Edges []string `json:"edges"`
	Cost  int      `json:"cost"`
	Risk  string   `json:"risk"`
}

const maxPathViews = 50

func pathViews(g *bhGraph, paths []attackPath) []pathView {
	var out []pathView
	for _, p := range paths[:min(len(paths), maxPathViews)] {
		v := pathView{Edges: p.Labels, Cost: p.Cost, Risk: pathSeverity(p.Hops)}
		for _, n := range p.Nodes {
			v.Nodes = append(v.Nodes, nodeName(g, n))
		}
		out = append(out, v)
	}
	return out
}

const maxDrawn = 12 // more paths than this make the picture unreadable

// pathMap draws the first paths as one picture: starts on the left, targets on
// the right, shared steps drawn once and thicker the more paths use them.
func pathMap(paths []pathView) string {
	paths = paths[:min(len(paths), maxDrawn)]
	type link struct{ from, to string }
	column, uses := map[string]int{}, map[link]int{}
	labels, target := map[link]string{}, map[string]bool{}
	var nodes []string
	var links []link
	for _, p := range paths {
		for i, n := range p.Nodes {
			if _, seen := column[n]; !seen {
				nodes = append(nodes, n)
			}
			column[n] = max(column[n], i)
			if i+1 < len(p.Nodes) {
				l := link{n, p.Nodes[i+1]}
				if uses[l] == 0 {
					links = append(links, l)
					labels[l] = p.Edges[i]
				}
				uses[l]++
			}
		}
		target[p.Nodes[len(p.Nodes)-1]] = true
	}
	// Every step points right; the limit ends the search if steps form a circle
	for round, moved := 0, true; moved && round < len(nodes); round++ {
		moved = false
		for _, l := range links {
			if column[l.to] <= column[l.from] && column[l.from]+1 < len(nodes) {
				column[l.to], moved = column[l.from]+1, true
			}
		}
	}
	const colW, rowH, boxW, boxH = 262, 62, 182, 34
	rows, y, cols := map[int]int{}, map[string]int{}, 0
	for _, n := range nodes {
		c := column[n]
		y[n] = rows[c]
		rows[c]++
		cols = max(cols, c+1)
	}
	height := 0
	for _, n := range rows {
		height = max(height, n)
	}
	at := func(n string) (int, int) {
		c := column[n]
		// centre every column vertically
		return 10 + c*colW, 10 + y[n]*rowH + (height-rows[c])*rowH/2
	}
	e := html.EscapeString
	var b strings.Builder
	w, h := 20+(cols-1)*colW+boxW, 20+height*rowH
	fmt.Fprintf(&b, `<div class="card" style="overflow-x:auto"><svg viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="Attack paths" style="font:12px system-ui,sans-serif;max-width:100%%;height:auto">`, w, h, w, h)
	b.WriteString(`<defs><marker id="ar" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" markerUnits="userSpaceOnUse" orient="auto"><path d="M0 0L8 4L0 8z" fill="var(--muted)"/></marker></defs>`)
	for _, l := range links {
		x1, y1 := at(l.from)
		x2, y2 := at(l.to)
		x1, y1, y2 = x1+boxW, y1+boxH/2, y2+boxH/2
		fmt.Fprintf(&b, `<path d="M%d %dC%d %d %d %d %d %d" fill="none" stroke="var(--muted)" stroke-width="%.1f" marker-end="url(#ar)"><title>%s — %s → %s, on %d path(s)</title></path>`,
			x1, y1, x1+30, y1, x2-30, y2, x2, y2, min(1+float64(uses[l])*0.8, 5), e(l.from), e(labels[l]), e(l.to), uses[l])
		fmt.Fprintf(&b, `<text x="%d" y="%d" text-anchor="middle" fill="var(--ink2)" font-size="10" style="paint-order:stroke;stroke:var(--surface);stroke-width:4px">%s</text>`,
			(x1+x2)/2, (y1+y2)/2-5, e(trunc(labels[l], 14)))
	}
	for _, n := range nodes {
		x, y := at(n)
		stroke := "var(--brand)"
		if target[n] {
			stroke = severityHex["high"]
		}
		fmt.Fprintf(&b, `<g><title>%s</title><rect x="%d" y="%d" width="%d" height="%d" rx="8" fill="var(--chip)" stroke="%s" stroke-width="1.5"/><text x="%d" y="%d" text-anchor="middle" fill="var(--ink)">%s</text></g>`,
			e(n), x, y, boxW, boxH, stroke, x+boxW/2, y+boxH/2+4, e(trunc(n, 23)))
	}
	b.WriteString("</svg></div>\n")
	return b.String()
}

// HTML renders the report as one self-contained page.
func (r *Report) HTML() string {
	r.Finalize()
	e := func(s string) string { return html.EscapeString(stripANSI(s)) }
	var b strings.Builder
	if len(r.Findings) > 0 {
		c := severityCounts(r.Findings)
		tiles := [][3]string{{"Grade", r.Grade, "worst findings decide"}}
		for _, s := range []string{SevCritical, SevHigh, SevMedium, SevLow} {
			tiles = append(tiles, [3]string{strings.ToUpper(s[:1]) + strings.ToLower(s[1:]), strconv.Itoa(c[s]), "findings"})
		}
		b.WriteString(htmlTiles(tiles))
	}
	if len(r.Paths) > 0 {
		title := fmt.Sprintf("Attack paths (%d)", len(r.Paths))
		if len(r.Paths) > maxDrawn {
			title = fmt.Sprintf("Attack paths — the %d shortest of %d listed", maxDrawn, len(r.Paths))
		}
		b.WriteString("<h2>" + title + "</h2>" + pathMap(r.Paths))
		b.WriteString("<details><summary>All listed paths as text</summary>")
		for _, p := range r.Paths {
			b.WriteString(`<div class="path">` + htmlChip(strings.ToLower(p.Risk), p.Risk))
			for i, n := range p.Nodes {
				b.WriteString("<b>" + e(n) + "</b>")
				if i < len(p.Edges) {
					b.WriteString("<i>— " + e(p.Edges[i]) + " →</i>")
				}
			}
			b.WriteString("</div>")
		}
		b.WriteString("</details>\n")
	}
	if len(r.Findings) > 0 {
		fmt.Fprintf(&b, "<h2>Findings (%d)</h2>", len(r.Findings))
		b.WriteString(htmlSearch("Filter findings…"))
		for _, f := range r.Findings {
			open := ""
			if sevRank(f.Severity) >= 4 {
				open = " open"
			}
			b.WriteString(`<details class="find"` + open + "><summary>" + htmlChip(strings.ToLower(f.Severity), f.Severity) + e(f.Title) + "</summary>")
			for _, kvp := range [][2]string{{"Subject", f.Subject}, {"Detail", f.Description}, {"Evidence", f.Evidence},
				{"Fix", f.Remediation}, {"MITRE ATT&CK", strings.Join(f.ATTCK, ", ")}, {"Reference", f.Reference}} {
				if kvp[1] != "" {
					b.WriteString("<p><b>" + e(kvp[0]) + ":</b> " + e(kvp[1]) + "</p>")
				}
			}
			b.WriteString("</details>\n")
		}
	}
	if len(r.Headers) > 0 && len(r.Rows) > 0 {
		var rows [][]string
		for _, row := range r.Rows {
			cells := make([]string, len(r.Headers))
			for i := range cells {
				if i < len(row) {
					cells[i] = e(row[i])
				}
			}
			rows = append(rows, cells)
		}
		b.WriteString("<h2>Details</h2>" + htmlTable(r.Headers, rows, false))
	}
	if len(r.Metrics) > 0 {
		var rows [][]string
		for _, m := range r.Metrics {
			rows = append(rows, []string{e(m.Name), e(m.Value)})
		}
		b.WriteString("<h2>Numbers</h2>" + htmlTable([]string{"Metric", "Value"}, rows, false))
	}
	if r.Body != "" && len(r.Paths) == 0 {
		b.WriteString(`<h2>Output</h2><div class="card"><pre style="margin:0;overflow-x:auto">` + e(r.Body) + "</pre></div>\n")
	}
	if len(r.Notes) > 0 {
		b.WriteString(`<h2>Notes</h2><div class="card">`)
		for _, n := range r.Notes {
			b.WriteString("<p>" + e(n) + "</p>")
		}
		b.WriteString("</div>\n")
	}
	return htmlPage(appName, appVersion, appAuthor+" · "+appWebsite, r.Test,
		[][2]string{{"Input", stripANSI(r.Target)}, {"Generated", r.Timestamp}}, b.String(), "offline analysis of data you are authorised to hold")
}
