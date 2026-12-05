package main

import (
	"sort"
	"strings"
)

func bhSevWeight(s string) int {
	switch strings.ToUpper(s) {
	case SevCritical:
		return 40
	case SevHigh:
		return 25
	case SevMedium:
		return 12
	case SevLow:
		return 5
	case SevInfo:
		return 1
	}
	return 0
}

func bhGrade(fs []bhFinding) string {
	risk := 0
	for _, f := range fs {
		risk += bhSevWeight(f.Severity)
	}
	switch {
	case risk == 0:
		return "A+"
	case risk <= 5:
		return "A"
	case risk <= 15:
		return "B"
	case risk <= 30:
		return "C"
	case risk <= 60:
		return "D"
	case risk <= 100:
		return "E"
	default:
		return "F"
	}
}

// --- engine span ---
type GraphEdge struct {
	To     string
	Label  string
	Weight int
}

type Graph struct {
	Adj   map[string][]GraphEdge
	Nodes map[string]bool
}

func NewGraph() *Graph {
	return &Graph{Adj: map[string][]GraphEdge{}, Nodes: map[string]bool{}}
}

func (g *Graph) AddNode(n string) {
	if n == "" {
		return
	}
	g.Nodes[n] = true
	if _, ok := g.Adj[n]; !ok {
		g.Adj[n] = nil
	}
}

func (g *Graph) AddEdge(from, to, label string, weight int) {
	g.AddNode(from)
	g.AddNode(to)
	g.Adj[from] = append(g.Adj[from], GraphEdge{To: to, Label: label, Weight: weight})
}

// ShortestPath returns the min-weight path and total cost, or nil if none.
func (g *Graph) ShortestPath(src, dst string) ([]string, []string, int) {
	const inf = int(^uint(0) >> 1)
	dist := map[string]int{}
	prev := map[string]string{}
	prevLabel := map[string]string{}
	for n := range g.Nodes {
		dist[n] = inf
	}
	if _, ok := g.Nodes[src]; !ok {
		return nil, nil, -1
	}
	dist[src] = 0
	visited := map[string]bool{}
	for {
		u := ""
		best := inf
		for n, d := range dist {
			if !visited[n] && d < best {
				best = d
				u = n
			}
		}
		if u == "" {
			break
		}
		if u == dst {
			break
		}
		visited[u] = true
		for _, e := range g.Adj[u] {
			nd := dist[u] + e.Weight
			if nd < dist[e.To] {
				dist[e.To] = nd
				prev[e.To] = u
				prevLabel[e.To] = e.Label
			}
		}
	}
	if dist[dst] == inf {
		return nil, nil, -1
	}
	var path []string
	var labels []string
	cur := dst
	for cur != src {
		path = append([]string{cur}, path...)
		labels = append([]string{prevLabel[cur]}, labels...)
		p, ok := prev[cur]
		if !ok {
			return nil, nil, -1
		}
		cur = p
	}
	path = append([]string{src}, path...)
	return path, labels, dist[dst]
}

// ReachableFrom returns all nodes reachable from src (BFS).
func (g *Graph) ReachableFrom(src string) []string {
	seen := map[string]bool{src: true}
	queue := []string{src}
	var out []string
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for _, e := range g.Adj[u] {
			if !seen[e.To] {
				seen[e.To] = true
				out = append(out, e.To)
				queue = append(queue, e.To)
			}
		}
	}
	sort.Strings(out)
	return out
}
