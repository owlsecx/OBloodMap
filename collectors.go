package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

func parseBloodHoundJSON(text string) (*bhGraph, error) {
	g := &bhGraph{Nodes: map[string]*bhNode{}, Edges: nil, G: NewGraph()}
	text = strings.TrimSpace(text)
	if text == "" {
		return g, nil
	}
	// Try full BH dump: {"nodes":[...],"edges":[...]} or {"data":[...]}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &top); err == nil {
		if raw, ok := top["nodes"]; ok {
			var nodes []bhNode
			if json.Unmarshal(raw, &nodes) == nil {
				for i := range nodes {
					n := nodes[i]
					normalizeBHNode(&n)
					key := n.ObjectID
					if key == "" {
						key = n.Name
					}
					if key == "" {
						continue
					}
					cp := n
					g.Nodes[key] = &cp
					g.G.AddNode(key)
				}
			}
		}
		if raw, ok := top["edges"]; ok {
			var edges []map[string]interface{}
			if json.Unmarshal(raw, &edges) == nil {
				for _, e := range edges {
					src := fmt.Sprint(e["source"])
					if src == "<nil>" || src == "" {
						src = fmt.Sprint(e["Start"])
					}
					if src == "<nil>" {
						src = fmt.Sprint(e["start"])
					}
					dst := fmt.Sprint(e["target"])
					if dst == "<nil>" || dst == "" {
						dst = fmt.Sprint(e["End"])
					}
					if dst == "<nil>" {
						dst = fmt.Sprint(e["end"])
					}
					etype := fmt.Sprint(e["edge_type"])
					if etype == "<nil>" || etype == "" {
						etype = fmt.Sprint(e["type"])
					}
					if etype == "<nil>" || etype == "" {
						etype = fmt.Sprint(e["Label"])
					}
					if src == "" || dst == "" || etype == "" || src == "<nil>" || dst == "<nil>" {
						continue
					}
					be := bhEdge{
						Source: src, Target: dst, EdgeType: etype,
						IsACL: edgeIsACL(etype), Weight: edgeWeight(etype),
						Description: edgeAbuseNote(etype),
					}
					g.Edges = append(g.Edges, be)
					g.G.AddEdge(src, dst, etype, be.Weight)
					if _, ok := g.Nodes[src]; !ok {
						g.Nodes[src] = &bhNode{ObjectID: src, Name: src}
						g.G.AddNode(src)
					}
					if _, ok := g.Nodes[dst]; !ok {
						g.Nodes[dst] = &bhNode{ObjectID: dst, Name: dst}
						g.G.AddNode(dst)
					}
				}
			}
		}
		// BloodHound CE "data" array of objects with Aces / Members
		if raw, ok := top["data"]; ok {
			var items []map[string]interface{}
			if json.Unmarshal(raw, &items) == nil {
				ingestBHDataItems(g, items)
			}
		}
		if len(g.Nodes) > 0 || len(g.Edges) > 0 {
			return g, nil
		}
	}
	// Fallback: NDJSON (one JSON object per line) or edge CSV
	if strings.Contains(text, ",") && (strings.HasPrefix(strings.ToLower(text), "source") || strings.Contains(text, "edge_type") || strings.Contains(text, "MemberOf")) {
		return parseEdgeCSV(text)
	}
	// NDJSON
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var m map[string]interface{}
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if et, ok := m["edge_type"]; ok {
			src := fmt.Sprint(m["source"])
			dst := fmt.Sprint(m["target"])
			etype := fmt.Sprint(et)
			be := bhEdge{Source: src, Target: dst, EdgeType: etype, IsACL: edgeIsACL(etype), Weight: edgeWeight(etype), Description: edgeAbuseNote(etype)}
			g.Edges = append(g.Edges, be)
			g.G.AddEdge(src, dst, etype, be.Weight)
		} else if name, ok := m["name"]; ok {
			id := fmt.Sprint(m["ObjectIdentifier"])
			if id == "" || id == "<nil>" {
				id = fmt.Sprint(name)
			}
			n := &bhNode{ObjectID: id, Name: fmt.Sprint(name), Label: fmt.Sprint(m["label"])}
			if hv, ok := m["highvalue"].(bool); ok {
				n.HighValue = hv
			}
			if ow, ok := m["owned"].(bool); ok {
				n.Owned = ow
			}
			g.Nodes[id] = n
			g.G.AddNode(id)
		}
	}
	return g, nil
}

func ingestBHDataItems(g *bhGraph, items []map[string]interface{}) {
	for _, it := range items {
		props, _ := it["Properties"].(map[string]interface{})
		id := fmt.Sprint(it["ObjectIdentifier"])
		if id == "" || id == "<nil>" {
			if props != nil {
				id = fmt.Sprint(props["objectid"])
			}
		}
		name := ""
		if props != nil {
			name = fmt.Sprint(props["name"])
			if name == "<nil>" {
				name = fmt.Sprint(props["displayname"])
			}
		}
		if id == "" || id == "<nil>" {
			continue
		}
		n := &bhNode{ObjectID: id, Name: name, Properties: props}
		if props != nil {
			if hv, ok := props["highvalue"].(bool); ok {
				n.HighValue = hv
			}
			if en, ok := props["enabled"].(bool); ok {
				n.Enabled = en
			} else {
				n.Enabled = true
			}
			if ac, ok := props["admincount"].(bool); ok {
				n.AdminCount = ac
			}
		}
		if lbl, ok := it["ObjectType"].(string); ok {
			n.Label = lbl
		}
		g.Nodes[id] = n
		g.G.AddNode(id)
		// Aces
		if aces, ok := it["Aces"].([]interface{}); ok {
			for _, a := range aces {
				am, _ := a.(map[string]interface{})
				if am == nil {
					continue
				}
				principal := fmt.Sprint(am["PrincipalSID"])
				right := fmt.Sprint(am["RightName"])
				if principal == "" || principal == "<nil>" || right == "" {
					continue
				}
				be := bhEdge{Source: principal, Target: id, EdgeType: right, IsACL: true, Weight: edgeWeight(right), Description: edgeAbuseNote(right)}
				g.Edges = append(g.Edges, be)
				g.G.AddEdge(principal, id, right, be.Weight)
			}
		}
		// Members
		if members, ok := it["Members"].([]interface{}); ok {
			for _, m := range members {
				mm, _ := m.(map[string]interface{})
				mid := ""
				if mm != nil {
					mid = fmt.Sprint(mm["ObjectIdentifier"])
				} else {
					mid = fmt.Sprint(m)
				}
				if mid == "" || mid == "<nil>" {
					continue
				}
				be := bhEdge{Source: mid, Target: id, EdgeType: "MemberOf", Weight: 1, Description: edgeAbuseNote("MemberOf")}
				g.Edges = append(g.Edges, be)
				g.G.AddEdge(mid, id, "MemberOf", 1)
			}
		}
		// Sessions
		if sessions, ok := it["Sessions"].([]interface{}); ok {
			for _, s := range sessions {
				sm, _ := s.(map[string]interface{})
				if sm == nil {
					continue
				}
				user := fmt.Sprint(sm["UserSID"])
				comp := fmt.Sprint(sm["ComputerSID"])
				if user == "" || comp == "" {
					continue
				}
				be := bhEdge{Source: comp, Target: user, EdgeType: "HasSession", Weight: 3, Description: edgeAbuseNote("HasSession")}
				g.Edges = append(g.Edges, be)
				g.G.AddEdge(comp, user, "HasSession", 3)
			}
		}
		// LocalAdmins
		if las, ok := it["LocalAdmins"].([]interface{}); ok {
			for _, la := range las {
				lm, _ := la.(map[string]interface{})
				if lm == nil {
					continue
				}
				principal := fmt.Sprint(lm["ObjectIdentifier"])
				if principal == "" {
					continue
				}
				be := bhEdge{Source: principal, Target: id, EdgeType: "AdminTo", Weight: 2, Description: edgeAbuseNote("AdminTo")}
				g.Edges = append(g.Edges, be)
				g.G.AddEdge(principal, id, "AdminTo", 2)
			}
		}
	}
}

func normalizeBHNode(n *bhNode) {
	if n.Properties != nil {
		if hv, ok := n.Properties["highvalue"].(bool); ok {
			n.HighValue = hv
		}
		if ow, ok := n.Properties["owned"].(bool); ok {
			n.Owned = ow
		}
		if en, ok := n.Properties["enabled"].(bool); ok {
			n.Enabled = en
		}
		if ac, ok := n.Properties["admincount"].(bool); ok {
			n.AdminCount = ac
		}
		if name, ok := n.Properties["name"].(string); ok && n.Name == "" {
			n.Name = name
		}
	}
	if n.Name == "" {
		n.Name = n.ObjectID
	}
}

func parseEdgeCSV(text string) (*bhGraph, error) {
	g := &bhGraph{Nodes: map[string]*bhNode{}, Edges: nil, G: NewGraph()}
	headers, rows, err := parseCSVText(text)
	if err != nil {
		return g, err
	}
	hmap := map[string]int{}
	for i, h := range headers {
		hmap[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(row []string, keys ...string) string {
		for _, k := range keys {
			if i, ok := hmap[k]; ok && i < len(row) {
				return strings.TrimSpace(row[i])
			}
		}
		return ""
	}
	for _, row := range rows {
		src := get(row, "source", "start", "from", "principal")
		dst := get(row, "target", "end", "to", "object")
		etype := get(row, "edge_type", "edge", "type", "label", "right", "relation")
		if src == "" || dst == "" || etype == "" {
			continue
		}
		be := bhEdge{Source: src, Target: dst, EdgeType: etype, IsACL: edgeIsACL(etype), Weight: edgeWeight(etype), Description: edgeAbuseNote(etype)}
		g.Edges = append(g.Edges, be)
		g.G.AddEdge(src, dst, etype, be.Weight)
		if _, ok := g.Nodes[src]; !ok {
			g.Nodes[src] = &bhNode{ObjectID: src, Name: src}
		}
		if _, ok := g.Nodes[dst]; !ok {
			g.Nodes[dst] = &bhNode{ObjectID: dst, Name: dst}
		}
	}
	return g, nil
}
