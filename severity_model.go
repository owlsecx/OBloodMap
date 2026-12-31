package main

import (
	"container/heap"
	"slices"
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

type pathStep struct{ prev, label string }

type queueItem struct {
	node string
	cost int
}

type costQueue []queueItem

func (q costQueue) Len() int { return len(q) }
func (q costQueue) Less(i, j int) bool {
	if q[i].cost != q[j].cost {
		return q[i].cost < q[j].cost
	}
	return q[i].node < q[j].node
}
func (q costQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *costQueue) Push(x any)   { *q = append(*q, x.(queueItem)) }
func (q *costQueue) Pop() any {
	old := *q
	x := old[len(old)-1]
	*q = old[:len(old)-1]
	return x
}

// explore runs Dijkstra from src. Nodes in stop are reached but not passed
// through; edges for which skip is true are ignored.
func (g *Graph) explore(src string, stop map[string]bool, skip func(from string, e GraphEdge) bool) (map[string]int, map[string]pathStep) {
	dist := map[string]int{}
	prev := map[string]pathStep{}
	if !g.Nodes[src] {
		return dist, prev
	}
	dist[src] = 0
	q := &costQueue{{src, 0}}
	for q.Len() > 0 {
		it := heap.Pop(q).(queueItem)
		if it.cost > dist[it.node] || (stop[it.node] && it.node != src) {
			continue
		}
		for _, e := range g.Adj[it.node] {
			if skip != nil && skip(it.node, e) {
				continue
			}
			nd := it.cost + e.Weight
			if old, seen := dist[e.To]; !seen || nd < old {
				dist[e.To] = nd
				prev[e.To] = pathStep{it.node, e.Label}
				heap.Push(q, queueItem{e.To, nd})
			}
		}
	}
	return dist, prev
}

// tracePath rebuilds the node and edge lists found by explore.
func tracePath(prev map[string]pathStep, src, dst string) (nodes, labels []string) {
	for cur := dst; cur != src; cur = prev[cur].prev {
		nodes = append(nodes, cur)
		labels = append(labels, prev[cur].label)
	}
	nodes = append(nodes, src)
	slices.Reverse(nodes)
	slices.Reverse(labels)
	return nodes, labels
}

// costToTargets gives every node its cost to the nearest target.
func (g *Graph) costToTargets(targets []string) map[string]int {
	rev := NewGraph()
	for from, edges := range g.Adj {
		for _, e := range edges {
			rev.AddEdge(e.To, from, e.Label, e.Weight)
		}
	}
	const root = "\x00targets"
	for _, t := range targets {
		rev.AddEdge(root, t, "", 0)
	}
	dist, _ := rev.explore(root, nil, nil)
	return dist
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
