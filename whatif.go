package main

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// cutRule names edges to remove in a trial; "*" stands for anything.
type cutRule struct{ from, edge, to string }

// parseCut reads "SOURCE,EDGE,TARGET", the same order as the CSV input.
func parseCut(s string) (cutRule, error) {
	f := strings.Split(s, ",")
	if len(f) != 3 {
		return cutRule{}, fmt.Errorf("cut %q: write SOURCE,EDGE,TARGET (use * for any)", s)
	}
	for i := range f {
		if f[i] = strings.TrimSpace(f[i]); f[i] == "" {
			return cutRule{}, fmt.Errorf("cut %q: an empty part, use * for any", s)
		}
	}
	if f[0] == "*" && f[2] == "*" {
		return cutRule{}, fmt.Errorf("cut %q: name the source or the target", s)
	}
	return cutRule{f[0], edgeKey(f[1]), f[2]}, nil
}

// namesNode matches a full name, a name without its domain (HELPDESK for
// HELPDESK@CORP.LOCAL, DC01 for DC01.CORP.LOCAL), or an object ID.
func namesNode(g *bhGraph, want, id string) bool {
	name := nodeName(g, id)
	if want == "*" || strings.EqualFold(want, name) || strings.EqualFold(want, id) || strings.ToUpper(want) == shortUpper(name) {
		return true
	}
	n := g.Nodes[id]
	host, _, dotted := strings.Cut(name, ".")
	return dotted && n != nil && strings.EqualFold(n.Label, "Computer") && strings.EqualFold(want, host)
}

func (c cutRule) matches(g *bhGraph, e bhEdge) bool {
	return (c.edge == "*" || c.edge == edgeKey(e.EdgeType)) && namesNode(g, c.from, e.Source) && namesNode(g, c.to, e.Target)
}

// withoutEdges copies the graph, leaving out every edge a rule matches.
func withoutEdges(g *bhGraph, rules []cutRule) (*bhGraph, []bhEdge) {
	out := &bhGraph{Nodes: g.Nodes, G: NewGraph()}
	for id := range g.Nodes {
		out.G.AddNode(id)
	}
	var gone []bhEdge
	for _, e := range g.Edges {
		if slices.ContainsFunc(rules, func(c cutRule) bool { return c.matches(g, e) }) {
			gone = append(gone, e)
			continue
		}
		out.Edges = append(out.Edges, e)
		if edgeIsStep(e.EdgeType) {
			out.G.AddEdge(e.Source, e.Target, e.EdgeType, e.Weight)
		}
	}
	return out, gone
}

// exposedUsers lists the enabled ordinary users with a path to a high-value target.
func exposedUsers(g *bhGraph) map[string]bool {
	cost, out := g.G.costToTargets(findHighValueTargets(g)), map[string]bool{}
	for id, n := range g.Nodes {
		if _, ok := cost[id]; ok && strings.EqualFold(n.Label, "User") && !n.Disabled && !isHighValue(id, n) {
			out[nodeName(g, id)] = true
		}
	}
	return out
}

// whatIfReport removes the chosen edges in memory and searches the paths again.
func whatIfReport(g *bhGraph, src string, rules []cutRule) (*Report, error) {
	for _, c := range rules {
		if !slices.ContainsFunc(g.Edges, func(e bhEdge) bool { return c.matches(g, e) }) {
			return nil, fmt.Errorf("no edge in this export matches %s,%s,%s — check the names with --paths", c.from, c.edge, c.to)
		}
	}
	after, gone := withoutEdges(g, rules)
	starts, note := startPrincipals(g) // same starts before and after, or the numbers mean nothing
	hv := findHighValueTargets(g)
	before, left := rankPathsToTargets(g, starts, hv), rankPathsToTargets(after, starts, hv)
	r := newReport("What If", src)
	r.Add("Edges removed in this trial", strconv.Itoa(len(gone)))
	r.AddHL("Attack paths", fmt.Sprintf("%d → %d", len(before), len(left)))
	r.AddHL("Users with a path to a high-value target", fmt.Sprintf("%d → %d", len(exposedUsers(g)), len(exposedUsers(after))))
	key := func(p attackPath) string { return p.From + "\x00" + p.To }
	now := map[string]attackPath{}
	for _, p := range left {
		now[key(p)] = p
	}
	var rows [][]string
	broken := 0
	for _, p := range before {
		result := color("broken", cGreen)
		q, still := now[key(p)]
		switch {
		case !still:
			broken++
		case strings.Join(q.Nodes, "\x00") != strings.Join(p.Nodes, "\x00") || strings.Join(q.Labels, "\x00") != strings.Join(p.Labels, "\x00"):
			result = color(fmt.Sprintf("detour, %d hops (was %d)", q.Hops, p.Hops), cOrange)
		default:
			result = color("unchanged", cRed)
		}
		if len(rows) < CFG.Rows {
			rows = append(rows, []string{trunc(nodeName(g, p.From), 32), trunc(nodeName(g, p.To), 32), result})
		}
	}
	r.AddHL("Broken", fmt.Sprintf("%d of %d", broken, len(before)))
	r.SetTable([]string{"From", "To (high-value)", "After the cut"}, rows)
	r.Paths = pathViews(after, left)
	var b strings.Builder
	b.WriteString("Removed in this trial:\n")
	for i, e := range gone {
		if i == 40 {
			fmt.Fprintf(&b, "  … and %d more\n", len(gone)-40)
			break
		}
		fmt.Fprintf(&b, "  %s -[%s]-> %s\n", nodeName(g, e.Source), e.EdgeType, nodeName(g, e.Target))
	}
	r.Body = b.String()
	r.Note("A trial on the export only: nothing was changed in Active Directory.")
	if len(left) > 0 {
		r.Note("The drawing shows the paths that remain after the cut.")
	}
	if note != "" {
		r.Note(note)
	}
	addSkipped(r, g)
	return r, nil
}

// rightNames describes every dangerous right by names, so two exports compare.
func rightNames(g *bhGraph) map[string]bhEdge {
	out := map[string]bhEdge{}
	for _, e := range dangerousRights(g) {
		out[nodeName(g, e.Source)+" -["+edgeKey(e.EdgeType)+"]-> "+nodeName(g, e.Target)] = e
	}
	return out
}

func missingFrom[T any](a, b map[string]T) []string {
	var out []string
	for k := range a {
		if _, ok := b[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// compareReport shows what changed between two exports of the same domain.
func compareReport(old, new *bhGraph, oldSrc, newSrc string) *Report {
	r := newReport("Comparison", oldSrc+" → "+newSrc)
	oldRights, newRights := rightNames(old), rightNames(new)
	oldUsers, newUsers := exposedUsers(old), exposedUsers(new)
	oldHV, newHV := map[string]bool{}, map[string]bool{}
	for _, id := range findHighValueTargets(old) {
		oldHV[nodeName(old, id)] = true
	}
	for _, id := range findHighValueTargets(new) {
		newHV[nodeName(new, id)] = true
	}
	r.Add("Nodes", fmt.Sprintf("%d → %d", len(old.Nodes), len(new.Nodes)))
	r.Add("Edges", fmt.Sprintf("%d → %d", len(old.Edges), len(new.Edges)))
	r.AddHL("Dangerous rights", fmt.Sprintf("%d → %d", len(oldRights), len(newRights)))
	r.AddHL("Users with a path to a high-value target", fmt.Sprintf("%d → %d", len(oldUsers), len(newUsers)))
	r.Add("High-value targets", fmt.Sprintf("%d → %d", len(oldHV), len(newHV)))
	var rows [][]string
	list := func(change, clr string, names []string) {
		for _, n := range names {
			rows = append(rows, []string{color(change, clr), n})
		}
	}
	added := missingFrom(newRights, oldRights)
	for _, n := range added {
		e := newRights[n]
		sev := edgeSeverity(e.EdgeType)
		if !isHighValue(e.Target, new.Nodes[e.Target]) {
			sev = SevMedium
		}
		r.AddFinding(Finding{ID: "BH-NEW-RIGHT", Severity: sev, Title: "New dangerous right: " + n, Subject: "acl-edge",
			Description: e.Description, Remediation: "Confirm who granted this right and why; remove it if nobody can say."})
	}
	exposed := missingFrom(newUsers, oldUsers)
	if len(exposed) > 0 {
		r.AddFinding(Finding{ID: "BH-NEW-EXPOSED", Severity: SevHigh, Title: fmt.Sprintf("%d user(s) gained a path to a high-value target", len(exposed)),
			Subject: "attack-path", Evidence: strings.Join(exposed[:min(len(exposed), 20)], ", "), Remediation: "Run --paths on the new export to see the steps."})
	}
	list("right added", cRed, added)
	list("right removed", cGreen, missingFrom(oldRights, newRights))
	list("user now exposed", cRed, exposed)
	list("user no longer exposed", cGreen, missingFrom(oldUsers, newUsers))
	list("new high-value target", cOrange, missingFrom(newHV, oldHV))
	list("high-value target gone", cDim, missingFrom(oldHV, newHV))
	if len(rows) == 0 {
		r.Note("No difference in rights, exposed users or high-value targets.")
	}
	r.SetTable([]string{"Change", "What"}, rows)
	if len(added)+len(exposed) > 0 {
		r.exitCode = 3
	}
	addSkipped(r, old)
	addSkipped(r, new)
	return r
}
