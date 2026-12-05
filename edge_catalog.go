package main

import (
	"strconv"
)

var knownEdges = []string{"MemberOf", "AdminTo", "HasSession", "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner",
	"Owns", "ForceChangePassword", "AddMember", "AddKeyCredentialLink", "AllowedToDelegate", "AllowedToAct",
	"DCSync", "GetChanges", "GetChangesAll", "CanRDP", "CanPSRemote", "ExecuteDCOM", "SQLAdmin", "HasSIDHistory",
	"ReadLAPSPassword", "ReadGMSAPassword", "Contains", "GpLink", "TrustedBy", "SyncLAPSPassword"}

func catalogReport() *Report {
	r := newReport("Edge-Abuse Catalog", "BloodHound edges")
	var rows [][]string
	for _, e := range knownEdges {
		sev := edgeSeverity(e)
		note := edgeAbuseNote(e)
		acl := ""
		if edgeIsACL(e) {
			acl = "ACL"
		}
		rows = append(rows, []string{e, color(sev, sevColor(sev)), strconv.Itoa(edgeWeight(e)), acl, trunc(note, 50)})
	}
	table([]string{"Edge", "Severity", "Weight", "Kind", "Abuse"}, rows, nil)
	r.SkipPrint = true
	r.Add("Edges documented", strconv.Itoa(len(knownEdges)))
	return r
}
