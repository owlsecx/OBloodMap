package main

func riskBucket(score int) string {
	switch {
	case score >= 100:
		return "CRITICAL"
	case score >= 60:
		return "HIGH"
	case score >= 30:
		return "MEDIUM"
	case score >= 10:
		return "LOW"
	default:
		return "INFO"
	}
}

func combineGrades(gs ...string) string {
	worst := "A+"
	order := map[string]int{"A+": 0, "A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6}
	for _, g := range gs {
		if order[g] > order[worst] {
			worst = g
		}
	}
	return worst
}

var MITRE_PRIMARY = "TA0006"

var MITRE_TAGS = []string{"TA0006", "T1087", "T1087.002", "T1078", "T1078.002", "T1482", "T1069", "T1069.002", "T1003", "TA0008"}

func domainSummary() string {
	return "OBloodMap is an offline Active Directory attack-path graph mapper for " +
		"AUTHORIZED engagements. It ingests BloodHound-style collector JSON (or a " +
		"simplified edge CSV), builds a directed ACL/membership/session graph, finds " +
		"shortest weighted paths from owned principals to Domain Admins / Enterprise " +
		"Admins / high-value targets, ranks edges by abuse cost, and exports a graded " +
		"path report. It does NOT query live LDAP or run BloodHound collectors — bring " +
		"exported JSON/CSV from an authorized collection."
}
