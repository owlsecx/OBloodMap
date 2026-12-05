package main

import (
	"strings"
)

type bhNode struct {
	ObjectID   string                 `json:"ObjectIdentifier"`
	Name       string                 `json:"name"`
	Label      string                 `json:"label"` // User, Group, Computer, Domain, GPO, OU
	Properties map[string]interface{} `json:"Properties"`
	HighValue  bool
	Owned      bool
	Enabled    bool
	AdminCount bool
	SIDHistory []string
	SPNs       []string
}

type bhEdge struct {
	Source      string `json:"source"`
	Target      string `json:"target"`
	EdgeType    string `json:"edge_type"` // MemberOf, AdminTo, HasSession, ForceChangePassword, ...
	IsACL       bool
	Weight      int
	Description string
}

type bhGraph struct {
	Nodes map[string]*bhNode
	Edges []bhEdge
	G     *Graph
}

// edgeWeight returns Dijkstra cost — lower = easier abuse.
func edgeWeight(etype string) int {
	switch strings.ToUpper(etype) {
	case "MEMBEROF":
		return 1
	case "ADMINTO", "CANRDP", "CANPSREMOTE", "EXECUTEDCOM":
		return 2
	case "HASESSION", "SESSION":
		return 3
	case "FORCECHANGEPASSWORD", "ADDKEYCREDENTIALLINK", "ADDSELF":
		return 4
	case "GENERICALL", "GENERICWRITE", "WRITEOWNER", "WRITEDACL", "ALLOWSNTOTARGET", "ALLOWSNTODOMAIN":
		return 5
	case "OWNS", "OWNER":
		return 5
	case "DCYNC", "GETCHANGES", "GETCHANGESALL", "GETCHANGESINFILTEREDSET":
		return 6
	case "ADDALLOWEDTOACT", "ALLOWEDTOACT", "ADDALLOWEDTOACTONBEHALFOFOTHERIDENTITY":
		return 7
	case "SQLADMIN", "READGBITPLANPASSWORD", "DUMPSMSA":
		return 8
	case "GPOLINK", "CONTAINEDBY":
		return 9
	case "TRUSTEDBY", "SAMENAME":
		return 10
	default:
		return 8
	}
}

func edgeIsACL(etype string) bool {
	switch strings.ToUpper(etype) {
	case "GENERICALL", "GENERICWRITE", "WRITEOWNER", "WRITEDACL", "FORCECHANGEPASSWORD",
		"ADDKEYCREDENTIALLINK", "ADDSELF", "OWNS", "OWNER", "ALLOWSNTOTARGET",
		"ADDALLOWEDTOACT", "ALLOWEDTOACT", "GETCHANGES", "GETCHANGESALL", "DCYNC":
		return true
	}
	return false
}

func edgeAbuseNote(etype string) string {
	switch strings.ToUpper(etype) {
	case "MEMBEROF":
		return "Group membership — inherit group privileges."
	case "ADMINTO":
		return "Local admin on computer — dump creds / lateral."
	case "HASESSION", "SESSION":
		return "Active session — steal token / credential from host."
	case "FORCECHANGEPASSWORD":
		return "Reset target password without knowing current."
	case "GENERICALL":
		return "Full control ACE — add SPN, reset pwd, shadow credentials, etc."
	case "GENERICWRITE":
		return "Write properties — SPN for Kerberoast, or shadow credentials."
	case "WRITEOWNER":
		return "Take ownership then grant self FullControl."
	case "WRITEDACL":
		return "Modify DACL — grant self GenericAll."
	case "ADDKEYCREDENTIALLINK":
		return "Shadow Credentials — PKINIT as target (Whisker/Certipy)."
	case "DCYNC", "GETCHANGES", "GETCHANGESALL":
		return "DCSync rights — replicate secrets (KRBTGT, DA hashes)."
	case "ADDALLOWEDTOACT", "ALLOWEDTOACT":
		return "Resource-Based Constrained Delegation abuse."
	case "OWNS", "OWNER":
		return "Object owner — can rewrite DACL."
	case "CANRDP":
		return "RDP access — interactive logon as that principal."
	case "CANPSREMOTE":
		return "WinRM/PSRemoting — remote shell as principal."
	case "EXECUTEDCOM":
		return "DCOM execution path on target host."
	case "ADDSELF":
		return "Add self to group — escalate membership."
	default:
		return "Edge may enable privilege escalation or lateral movement."
	}
}

func edgeSeverity(etype string) string {
	w := edgeWeight(etype)
	switch {
	case w <= 2:
		return SevCritical
	case w <= 4:
		return SevHigh
	case w <= 6:
		return SevMedium
	case w <= 8:
		return SevLow
	default:
		return SevInfo
	}
}
