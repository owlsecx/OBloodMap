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
	Disabled   bool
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
	// Skipped lists files of a folder or archive that could not be read.
	Skipped []string
	seen    map[string]bool
}

// edgeKey returns the canonical upper-case form of an edge type.
func edgeKey(etype string) string {
	switch u := strings.ToUpper(strings.TrimSpace(etype)); u {
	case "SESSION":
		return "HASSESSION"
	case "OWNER":
		return "OWNS"
	default:
		return u
	}
}

// edgeWeight returns Dijkstra cost — lower = easier abuse.
func edgeWeight(etype string) int {
	switch edgeKey(etype) {
	case "MEMBEROF":
		return 1
	case "ADMINTO", "CANRDP", "CANPSREMOTE", "EXECUTEDCOM":
		return 2
	case "HASSESSION":
		return 3
	case "FORCECHANGEPASSWORD", "ADDKEYCREDENTIALLINK", "ADDSELF", "ADDMEMBER",
		"READLAPSPASSWORD", "SYNCLAPSPASSWORD", "READGMSAPASSWORD":
		return 4
	case "GENERICALL", "GENERICWRITE", "WRITEOWNER", "WRITEDACL", "OWNS", "ALLEXTENDEDRIGHTS":
		return 5
	case "DCSYNC", "GETCHANGES", "GETCHANGESALL", "GETCHANGESINFILTEREDSET":
		return 6
	case "ADDALLOWEDTOACT", "ALLOWEDTOACT", "ALLOWEDTODELEGATE":
		return 7
	case "GPLINK", "CONTAINS":
		return 9
	case "TRUSTEDBY":
		return 10
	default:
		return 8
	}
}

func edgeIsACL(etype string) bool {
	switch edgeKey(etype) {
	case "GENERICALL", "GENERICWRITE", "WRITEOWNER", "WRITEDACL", "FORCECHANGEPASSWORD",
		"ADDKEYCREDENTIALLINK", "ADDSELF", "ADDMEMBER", "OWNS", "ALLEXTENDEDRIGHTS",
		"ADDALLOWEDTOACT", "ALLOWEDTOACT", "GETCHANGES", "GETCHANGESALL",
		"GETCHANGESINFILTEREDSET", "DCSYNC", "READLAPSPASSWORD", "SYNCLAPSPASSWORD",
		"READGMSAPASSWORD":
		return true
	}
	return false
}

// edgeIsStep is false for rights that give nothing on their own: GetChanges
// needs GetChangesAll as well before it becomes a DCSync.
func edgeIsStep(etype string) bool {
	switch edgeKey(etype) {
	case "GETCHANGES", "GETCHANGESINFILTEREDSET":
		return false
	}
	return true
}

func edgeAbuseNote(etype string) string {
	switch edgeKey(etype) {
	case "MEMBEROF":
		return "Group membership — inherit group privileges."
	case "ADMINTO":
		return "Local admin on computer — dump creds / lateral."
	case "HASSESSION":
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
	case "ALLEXTENDEDRIGHTS":
		return "All extended rights — reset password or read LAPS."
	case "ADDKEYCREDENTIALLINK":
		return "Shadow Credentials — PKINIT as target (Whisker/Certipy)."
	case "DCSYNC", "GETCHANGESALL":
		return "DCSync rights — replicate secrets (KRBTGT, DA hashes)."
	case "GETCHANGES", "GETCHANGESINFILTEREDSET":
		return "Half of DCSync — needs GetChangesAll as well."
	case "ADDALLOWEDTOACT", "ALLOWEDTOACT":
		return "Resource-Based Constrained Delegation abuse."
	case "ALLOWEDTODELEGATE":
		return "Constrained delegation — impersonate users to the target service."
	case "OWNS":
		return "Object owner — can rewrite DACL."
	case "CANRDP":
		return "RDP access — interactive logon on the host."
	case "CANPSREMOTE":
		return "WinRM/PSRemoting — remote shell on the host."
	case "EXECUTEDCOM":
		return "DCOM execution path on target host."
	case "ADDSELF":
		return "Add self to group — escalate membership."
	case "ADDMEMBER":
		return "Add any account to the group — inherit its privileges."
	case "SQLADMIN":
		return "SQL Server sysadmin — run commands on the database host."
	case "HASSIDHISTORY":
		return "SIDHistory carries the privileges of another account."
	case "READLAPSPASSWORD", "SYNCLAPSPASSWORD":
		return "Read the LAPS local administrator password."
	case "READGMSAPASSWORD":
		return "Read the managed service account password."
	case "CONTAINS":
		return "Container — control is inherited by the objects inside."
	case "GPLINK":
		return "GPO applies here — who edits the GPO runs code on these hosts."
	case "TRUSTEDBY":
		return "Domain trust — check SID filtering across the trust."
	default:
		return "Edge may enable privilege escalation or lateral movement."
	}
}

// edgeSeverity rates what the right gives over its target.
func edgeSeverity(etype string) string {
	switch edgeKey(etype) {
	case "DCSYNC", "GETCHANGESALL", "GENERICALL", "WRITEDACL", "WRITEOWNER", "OWNS", "ALLEXTENDEDRIGHTS":
		return SevCritical
	case "GENERICWRITE", "FORCECHANGEPASSWORD", "ADDMEMBER", "ADDSELF", "ADDKEYCREDENTIALLINK",
		"ADMINTO", "HASSESSION", "ALLOWEDTOACT", "ADDALLOWEDTOACT", "ALLOWEDTODELEGATE",
		"READLAPSPASSWORD", "SYNCLAPSPASSWORD", "READGMSAPASSWORD", "HASSIDHISTORY":
		return SevHigh
	case "MEMBEROF", "CONTAINS":
		return SevLow
	default:
		return SevMedium
	}
}
