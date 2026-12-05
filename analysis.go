package main

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

func analyzeBloodMap(g *bhGraph, target string) bhResult {
	res := bhResult{Target: target, Tool: appName, Stats: map[string]string{}}
	var findings []bhFinding

	hv := findHighValueTargets(g)
	owned := findOwnedPrincipals(g)
	if len(owned) == 0 {
		// if nothing marked owned, treat low-priv looking users as starting points for demo/lab
		for id, n := range g.Nodes {
			lbl := strings.ToLower(n.Label)
			if (lbl == "user" || lbl == "" || strings.Contains(strings.ToLower(n.Name), "user")) && !n.HighValue && !isHighValueName(n.Name) {
				owned = append(owned, id)
			}
		}
		sort.Strings(owned)
		if len(owned) > 8 {
			owned = owned[:8]
		}
	}

	aclEdges, sessionEdges, adminEdges, memberEdges := 0, 0, 0, 0
	etypeCounts := map[string]int{}
	for _, e := range g.Edges {
		etypeCounts[strings.ToUpper(e.EdgeType)]++
		if e.IsACL {
			aclEdges++
		}
		switch strings.ToUpper(e.EdgeType) {
		case "HASESSION", "SESSION":
			sessionEdges++
		case "ADMINTO":
			adminEdges++
		case "MEMBEROF":
			memberEdges++
		}
	}

	// Dangerous ACL findings
	dangerACL := []string{"GENERICALL", "GENERICWRITE", "WRITEOWNER", "WRITEDACL", "FORCECHANGEPASSWORD", "ADDKEYCREDENTIALLINK", "DCYNC", "GETCHANGESALL", "GETCHANGES"}
	n := 0
	for _, e := range g.Edges {
		up := strings.ToUpper(e.EdgeType)
		for _, d := range dangerACL {
			if up == d {
				n++
				sev := edgeSeverity(e.EdgeType)
				srcName := e.Source
				dstName := e.Target
				if nn, ok := g.Nodes[e.Source]; ok && nn.Name != "" {
					srcName = nn.Name
				}
				if nn, ok := g.Nodes[e.Target]; ok && nn.Name != "" {
					dstName = nn.Name
				}
				hvMark := ""
				if isHighValueName(dstName) || (g.Nodes[e.Target] != nil && g.Nodes[e.Target].HighValue) {
					hvMark = " [HIGH-VALUE TARGET]"
					if sevRank(sev) < sevRank(SevHigh) {
						sev = SevHigh
					}
				}
				findings = append(findings, bhFinding{
					ID: fmt.Sprintf("BH-ACL-%03d", n), Title: e.EdgeType + ": " + srcName + " → " + dstName + hvMark,
					Severity: sev, Category: "acl-edge",
					Detail:      e.Description + " weight=" + strconv.Itoa(e.Weight),
					Evidence:    srcName + " -[" + e.EdgeType + "]-> " + dstName,
					Remediation: "Remove unnecessary ACE; apply least privilege; audit with dsacls / BloodHound.",
					Mitre:       []string{"T1078", "T1003", "TA0006"}, Score: bhSevWeight(sev),
				})
				if n >= 40 {
					break
				}
			}
		}
		if n >= 40 {
			break
		}
	}

	// Path findings
	paths := rankPathsToTargets(g, owned, hv, 1)
	for i, p := range paths {
		if i >= 15 {
			break
		}
		sev := SevMedium
		if p.Hops <= 2 {
			sev = SevCritical
		} else if p.Hops <= 4 {
			sev = SevHigh
		}
		fromName, toName := p.From, p.To
		if nn, ok := g.Nodes[p.From]; ok && nn.Name != "" {
			fromName = nn.Name
		}
		if nn, ok := g.Nodes[p.To]; ok && nn.Name != "" {
			toName = nn.Name
		}
		findings = append(findings, bhFinding{
			ID:       fmt.Sprintf("BH-PATH-%03d", i+1),
			Title:    fmt.Sprintf("Attack path (%d hops, cost %d): %s → %s", p.Hops, p.Cost, fromName, toName),
			Severity: sev, Category: "attack-path",
			Detail:      pathRender(p, g),
			Evidence:    strings.Join(p.Labels, " > "),
			Remediation: "Break the cheapest edge (often ACL or AdminTo); remove session exposure; tier admins.",
			Mitre:       []string{"TA0008", "T1078", "T1087.002"}, Score: bhSevWeight(sev) + (10 - clampInt(p.Hops, 0, 9)),
		})
	}

	if len(paths) == 0 && len(hv) > 0 && len(owned) > 0 {
		findings = append(findings, bhFinding{
			ID: "BH-PATH-NONE", Title: "No path from owned principals to high-value targets",
			Severity: SevInfo, Category: "attack-path",
			Detail: "Graph contains HV targets but no reachable path from marked owned nodes — good isolation or incomplete collection.",
			Mitre:  []string{"TA0008"}, Score: 1,
		})
	}

	// Unconstrained / RBCD / DCSync summary findings
	if etypeCounts["DCYNC"]+etypeCounts["GETCHANGES"]+etypeCounts["GETCHANGESALL"] > 0 {
		findings = append(findings, bhFinding{
			ID: "BH-DCSYNC-SUM", Title: "DCSync-capable principals present",
			Severity: SevCritical, Category: "dcsync",
			Detail: fmt.Sprintf("GetChanges/GetChangesAll/DCSync edges: %d — domain secret replication possible.",
				etypeCounts["DCYNC"]+etypeCounts["GETCHANGES"]+etypeCounts["GETCHANGESALL"]),
			Remediation: "Restrict replication rights to Domain Controllers only; monitor 4662.",
			Mitre:       []string{"T1003.006", "TA0006"}, Score: bhSevWeight(SevCritical),
		})
	}
	if etypeCounts["ADDKEYCREDENTIALLINK"] > 0 {
		findings = append(findings, bhFinding{
			ID: "BH-SHADOW-SUM", Title: "Shadow Credentials edges present",
			Severity: SevHigh, Category: "shadow-creds",
			Detail:      fmt.Sprintf("%d AddKeyCredentialLink edges — PKINIT impersonation path.", etypeCounts["ADDKEYCREDENTIALLINK"]),
			Remediation: "Audit msDS-KeyCredentialLink writes; alert on 5136.",
			Mitre:       []string{"T1556", "TA0006"}, Score: bhSevWeight(SevHigh),
		})
	}
	if sessionEdges > 0 {
		findings = append(findings, bhFinding{
			ID: "BH-SESSION-SUM", Title: "Session edges expose credential theft opportunities",
			Severity: SevMedium, Category: "sessions",
			Detail:      fmt.Sprintf("%d HasSession edges — admin sessions on workstations enable lateral.", sessionEdges),
			Remediation: "Enforce Tier Model; restrict DA logons to Tier 0; use PAWs.",
			Mitre:       []string{"T1003", "TA0008"}, Score: bhSevWeight(SevMedium),
		})
	}

	res.Findings = findings
	res.Stats["nodes"] = strconv.Itoa(len(g.Nodes))
	res.Stats["edges"] = strconv.Itoa(len(g.Edges))
	res.Stats["acl_edges"] = strconv.Itoa(aclEdges)
	res.Stats["sessions"] = strconv.Itoa(sessionEdges)
	res.Stats["admin_to"] = strconv.Itoa(adminEdges)
	res.Stats["memberof"] = strconv.Itoa(memberEdges)
	res.Stats["high_value"] = strconv.Itoa(len(hv))
	res.Stats["owned"] = strconv.Itoa(len(owned))
	res.Stats["paths_found"] = strconv.Itoa(len(paths))
	if len(paths) > 0 {
		res.Stats["cheapest_cost"] = strconv.Itoa(paths[0].Cost)
		res.Stats["cheapest_hops"] = strconv.Itoa(paths[0].Hops)
	}
	res.Grade = bhGrade(findings)
	res.Notes = append(res.Notes, "Offline graph analysis only — no live LDAP/BloodHound collection was performed.")
	res.Notes = append(res.Notes, fmt.Sprintf("Edge type diversity: %d distinct relation kinds.", len(etypeCounts)))
	return res
}

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }
