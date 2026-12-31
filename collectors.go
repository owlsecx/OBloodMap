package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

func newBHGraph() *bhGraph { return &bhGraph{Nodes: map[string]*bhNode{}, G: NewGraph()} }

// field returns the first non-empty value among keys, ignoring case.
func field(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			for mk, mv := range m {
				if strings.EqualFold(mk, k) {
					v, ok = mv, true
					break
				}
			}
		}
		switch x := v.(type) {
		case string:
			if x != "" {
				return x
			}
		case json.Number:
			return x.String()
		}
	}
	return ""
}

// flagOf reads a boolean written as true, "true" or 1, on the node or in Properties.
func flagOf(m, props map[string]any, key string) (value, found bool) {
	for _, src := range []map[string]any{m, props} {
		for k, v := range src {
			if !strings.EqualFold(k, key) {
				continue
			}
			switch x := v.(type) {
			case bool:
				return x, true
			case string:
				return strings.EqualFold(x, "true") || x == "1", true
			case json.Number:
				return x.String() != "0", true
			}
		}
	}
	return false, false
}

// addNode stores a node; a stub created earlier by an edge is completed.
func (g *bhGraph) addNode(id, name, label string) *bhNode {
	n, ok := g.Nodes[id]
	if !ok {
		n = &bhNode{ObjectID: id, Name: id, Enabled: true}
		g.Nodes[id] = n
		g.G.AddNode(id)
	}
	if name != "" {
		n.Name = name
	}
	if label != "" {
		n.Label = label
	}
	return n
}

func (g *bhGraph) addEdge(src, dst, etype string) {
	if src == "" || dst == "" || etype == "" || src == dst {
		return
	}
	key := src + "\x00" + dst + "\x00" + edgeKey(etype)
	if g.seen == nil {
		g.seen = map[string]bool{}
	}
	if g.seen[key] {
		return
	}
	g.seen[key] = true
	g.addNode(src, "", "")
	g.addNode(dst, "", "")
	g.Edges = append(g.Edges, bhEdge{Source: src, Target: dst, EdgeType: etype,
		IsACL: edgeIsACL(etype), Weight: edgeWeight(etype), Description: edgeAbuseNote(etype)})
	if edgeIsStep(etype) {
		g.G.AddEdge(src, dst, etype, edgeWeight(etype))
	}
}

// readNode adds one node written as a JSON object.
func (g *bhGraph) readNode(m map[string]any, label string) string {
	props, _ := m["Properties"].(map[string]any)
	if props == nil {
		props, _ = m["properties"].(map[string]any)
	}
	id := field(m, "ObjectIdentifier", "objectid", "object_id", "id")
	if id == "" {
		id = field(props, "objectid", "objectsid")
	}
	name := field(m, "name")
	if name == "" {
		name = field(props, "name", "displayname")
	}
	if id == "" {
		id = name
	}
	if id == "" {
		return ""
	}
	if l := field(m, "label", "ObjectType", "kind"); l != "" {
		label = l
	}
	n := g.addNode(id, name, label)
	n.Properties = props
	if v, ok := flagOf(m, props, "highvalue"); ok {
		n.HighValue = v
	}
	if v, ok := flagOf(m, props, "owned"); ok {
		n.Owned = v
	}
	if v, ok := flagOf(m, props, "admincount"); ok {
		n.AdminCount = v
	}
	if v, ok := flagOf(m, props, "enabled"); ok {
		n.Enabled, n.Disabled = v, !v
	}
	return id
}

func (g *bhGraph) readEdge(m map[string]any) {
	g.addEdge(field(m, "source", "start", "from"), field(m, "target", "end", "to"),
		field(m, "edge_type", "type", "label", "kind"))
}

func decodeObject(text string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("more than one JSON object")
	}
	return m, nil
}

func objects(v any) []map[string]any {
	list, _ := v.([]any)
	var out []map[string]any
	for _, x := range list {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func parseBloodHoundJSON(g *bhGraph, text string) error {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	before := len(g.Nodes)
	// Full dump: {"nodes":[...],"edges":[...]} or a SharpHound file {"data":[...],"meta":{...}}
	top, err := decodeObject(text)
	if err == nil {
		for _, m := range objects(top["nodes"]) {
			g.readNode(m, "")
		}
		for _, m := range objects(top["edges"]) {
			g.readEdge(m)
		}
		meta, _ := top["meta"].(map[string]any)
		ingestBHDataItems(g, objects(top["data"]), bhLabel(field(meta, "type")))
		if len(g.Nodes) > before || top["data"] != nil || top["nodes"] != nil {
			return nil
		}
	}
	// NDJSON: one node or edge per line
	for _, line := range strings.Split(text, "\n") {
		m, lineErr := decodeObject(strings.TrimSpace(line))
		if lineErr != nil {
			continue
		}
		if field(m, "source", "start") != "" {
			g.readEdge(m)
		} else {
			g.readNode(m, "")
		}
	}
	if len(g.Nodes) == before && err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	return nil
}

// bhLabel turns the SharpHound file type ("users") into a node label ("User").
func bhLabel(fileType string) string {
	switch t := strings.ToLower(fileType); t {
	case "":
		return ""
	case "gpos":
		return "GPO"
	case "ous":
		return "OU"
	default:
		t = strings.TrimSuffix(t, "s")
		return strings.ToUpper(t[:1]) + t[1:]
	}
}

// results unwraps {"Results":[...]} (SharpHound v4+) or a plain list (v3).
func results(v any) []any {
	if m, ok := v.(map[string]any); ok {
		v = m["Results"]
	}
	list, _ := v.([]any)
	return list
}

// Local groups whose members get rights on the computer.
var localGroupEdges = map[string]string{
	"-544": "AdminTo", "-555": "CanRDP", "-562": "ExecuteDCOM", "-580": "CanPSRemote",
}

func ingestBHDataItems(g *bhGraph, items []map[string]any, label string) {
	for _, it := range items {
		id := g.readNode(it, label)
		if id == "" {
			continue
		}
		// principal reads an entry written as an object or as a plain SID
		principal := func(x any) string {
			if s, ok := x.(string); ok {
				return s
			}
			m, _ := x.(map[string]any)
			sid := field(m, "ObjectIdentifier", "MemberId", "UserSID", "PrincipalSID")
			if sid != "" {
				if l := field(m, "ObjectType", "MemberType", "PrincipalType"); l != "" && l != "Base" {
					g.addNode(sid, "", l)
				}
			}
			return sid
		}
		for _, a := range objects(it["Aces"]) {
			g.addEdge(principal(a), id, field(a, "RightName"))
		}
		for _, m := range results(it["Members"]) {
			g.addEdge(principal(m), id, "MemberOf")
		}
		g.addEdge(id, field(it, "PrimaryGroupSID"), "MemberOf")
		for _, key := range []string{"Sessions", "PrivilegedSessions", "RegistrySessions"} {
			for _, x := range results(it[key]) {
				m, _ := x.(map[string]any)
				comp := field(m, "ComputerSID")
				if comp == "" {
					comp = id
				}
				if user := field(m, "UserSID"); user != "" {
					g.addNode(user, "", "User")
					g.addEdge(comp, user, "HasSession")
				}
			}
		}
		for key, etype := range map[string]string{"LocalAdmins": "AdminTo", "RemoteDesktopUsers": "CanRDP",
			"DcomUsers": "ExecuteDCOM", "PSRemoteUsers": "CanPSRemote", "AllowedToAct": "AllowedToAct"} {
			for _, x := range results(it[key]) {
				g.addEdge(principal(x), id, etype)
			}
		}
		for _, lg := range objects(it["LocalGroups"]) {
			for suffix, etype := range localGroupEdges {
				if strings.HasSuffix(field(lg, "ObjectIdentifier"), suffix) {
					for _, x := range results(lg) {
						g.addEdge(principal(x), id, etype)
					}
				}
			}
		}
		for key, etype := range map[string]string{"AllowedToDelegate": "AllowedToDelegate",
			"ChildObjects": "Contains", "HasSIDHistory": "HasSIDHistory"} {
			for _, x := range results(it[key]) {
				g.addEdge(id, principal(x), etype)
			}
		}
		for _, l := range objects(it["Links"]) {
			g.addEdge(field(l, "GUID"), id, "GpLink")
		}
	}
	// the lists above come from maps: keep the same order on every run
	sort.SliceStable(g.Edges, func(i, j int) bool {
		a, b := g.Edges[i], g.Edges[j]
		return a.Source+"\x00"+a.Target+"\x00"+a.EdgeType < b.Source+"\x00"+b.Target+"\x00"+b.EdgeType
	})
	for _, edges := range g.G.Adj {
		sort.SliceStable(edges, func(i, j int) bool {
			return edges[i].To+"\x00"+edges[i].Label < edges[j].To+"\x00"+edges[j].Label
		})
	}
}

func parseEdgeCSV(g *bhGraph, text string) error {
	headers, rows, err := parseCSVText(text)
	if err != nil {
		return err
	}
	hmap := map[string]int{}
	for i, h := range headers {
		hmap[strings.ToLower(strings.TrimSpace(h))] = i
	}
	col := func(keys ...string) int {
		for _, k := range keys {
			if i, ok := hmap[k]; ok {
				return i
			}
		}
		return -1
	}
	src := col("source", "start", "from", "principal")
	dst := col("target", "end", "to", "object")
	etype := col("edge_type", "edge", "type", "label", "right", "relation")
	if src < 0 && dst < 0 && etype < 0 && len(headers) == 3 {
		// no header line: the documented order is source,edge,target
		rows = append([][]string{headers}, rows...)
		src, etype, dst = 0, 1, 2
	}
	if src < 0 || dst < 0 || etype < 0 {
		return errors.New("the CSV needs the columns source, edge and target")
	}
	for _, row := range rows {
		if len(row) > max(src, dst, etype) {
			g.addEdge(strings.TrimSpace(row[src]), strings.TrimSpace(row[dst]), strings.TrimSpace(row[etype]))
		}
	}
	return nil
}
