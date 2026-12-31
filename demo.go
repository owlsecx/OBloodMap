package main

import (
	"encoding/json"
)

func demoGraph() []byte {
	doc := map[string]any{
		"nodes": []map[string]any{
			{"ObjectIdentifier": "S-1-1", "name": "ALICE@CORP.LOCAL", "label": "User", "owned": true},
			{"ObjectIdentifier": "S-1-2", "name": "HELPDESK@CORP.LOCAL", "label": "Group"},
			{"ObjectIdentifier": "S-1-3", "name": "IT-ADMINS@CORP.LOCAL", "label": "Group"},
			{"ObjectIdentifier": "S-1-4", "name": "SVC-SQL@CORP.LOCAL", "label": "User"},
			{"ObjectIdentifier": "S-1-5", "name": "DOMAIN ADMINS@CORP.LOCAL", "label": "Group", "highvalue": true},
			{"ObjectIdentifier": "S-1-6", "name": "DC01.CORP.LOCAL", "label": "Computer", "highvalue": true},
			{"ObjectIdentifier": "S-1-7", "name": "BOB@CORP.LOCAL", "label": "User"},
			{"ObjectIdentifier": "S-1-8", "name": "CORP.LOCAL", "label": "Domain"},
		},
		"edges": []map[string]any{
			{"source": "S-1-1", "target": "S-1-2", "edge_type": "MemberOf"},
			{"source": "S-1-2", "target": "S-1-3", "edge_type": "GenericAll"},
			{"source": "S-1-3", "target": "S-1-5", "edge_type": "GenericWrite"},
			{"source": "S-1-1", "target": "S-1-4", "edge_type": "ForceChangePassword"},
			{"source": "S-1-4", "target": "S-1-6", "edge_type": "AdminTo"},
			{"source": "S-1-4", "target": "S-1-8", "edge_type": "DCSync"},
			{"source": "S-1-7", "target": "S-1-2", "edge_type": "MemberOf"},
		},
	}
	data, _ := json.MarshalIndent(doc, "", "  ")
	return data
}
