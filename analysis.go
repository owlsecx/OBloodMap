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

// dangerousRights returns the ACEs that let someone who is not an admin by
// design take over an object.
func dangerousRights(g *bhGraph) []bhEdge {
	var out []bhEdge
	for _, e := range g.Edges {
		if edgeIsACL(e.EdgeType) && sevRank(edgeSeverity(e.EdgeType)) >= sevRank(SevHigh) && !isExpectedAdmin(g, e.Source) {
			out = append(out, e)
		}
	}
	return out
}

func analyzeBloodMap(g *bhGraph, target string) bhResult {
	res := bhResult{Target: target, Tool: appName, Stats: map[string]string{}}
	var findings []bhFinding

	hv := findHighValueTargets(g)
	starts, startNote := startPrincipals(g)

	aclEdges, sessionEdges, adminEdges, memberEdges := 0, 0, 0, 0
	etypeCounts := map[string]int{}
	for _, e := range g.Edges {
		etypeCounts[edgeKey(e.EdgeType)]++
		if e.IsACL {
			aclEdges++
		}
		switch edgeKey(e.EdgeType) {
		case "HASSESSION":
			sessionEdges++
		case "ADMINTO":
			adminEdges++
		case "MEMBEROF":
			memberEdges++
		}
	}

	// Dangerous ACL findings: rights held by someone who is not an admin by design
	var aces []bhFinding
	dcsync, shadow := 0, 0
	for _, e := range dangerousRights(g) {
		sev := edgeSeverity(e.EdgeType)
		switch edgeKey(e.EdgeType) {
		case "DCSYNC", "GETCHANGESALL":
			dcsync++
		case "ADDKEYCREDENTIALLINK":
			shadow++
		}
		srcName, dstName := nodeName(g, e.Source), nodeName(g, e.Target)
		hvMark := " [HIGH-VALUE TARGET]"
		if !isHighValue(e.Target, g.Nodes[e.Target]) {
			hvMark = ""
			sev = SevMedium
		}
		aces = append(aces, bhFinding{
			Title:    e.EdgeType + ": " + srcName + " → " + dstName + hvMark,
			Severity: sev, Category: "acl-edge",
			Detail:      e.Description + " weight=" + strconv.Itoa(e.Weight),
			Evidence:    srcName + " -[" + e.EdgeType + "]-> " + dstName,
			Remediation: "Remove unnecessary ACE; apply least privilege; audit with dsacls / BloodHound.",
			Mitre:       []string{"T1078", "T1003", "TA0006"}, Score: bhSevWeight(sev),
		})
	}
	sort.SliceStable(aces, func(i, j int) bool { return sevRank(aces[i].Severity) > sevRank(aces[j].Severity) })
	if len(aces) > 40 {
		res.Notes = append(res.Notes, fmt.Sprintf("Showing the 40 most severe of %d dangerous ACEs.", len(aces)))
		aces = aces[:40]
	}
	for i := range aces {
		aces[i].ID = fmt.Sprintf("BH-ACL-%03d", i+1)
	}
	findings = append(findings, aces...)

	// Path findings
	paths := rankPathsToTargets(g, starts, hv)
	for i, p := range paths {
		if i >= 15 {
			break
		}
		sev := pathSeverity(p.Hops)
		fromName, toName := nodeName(g, p.From), nodeName(g, p.To)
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

	if len(paths) == 0 && len(hv) > 0 && len(starts) > 0 {
		findings = append(findings, bhFinding{
			ID: "BH-PATH-NONE", Title: "No path from the start principals to high-value targets",
			Severity: SevInfo, Category: "attack-path",
			Detail: "Graph contains HV targets but no reachable path from the start nodes — good isolation or incomplete collection.",
			Mitre:  []string{"TA0008"}, Score: 1,
		})
	}

	// Unconstrained / RBCD / DCSync summary findings
	if dcsync > 0 {
		findings = append(findings, bhFinding{
			ID: "BH-DCSYNC-SUM", Title: "DCSync-capable principals present",
			Severity: SevCritical, Category: "dcsync",
			Detail:      fmt.Sprintf("GetChangesAll/DCSync rights held outside the admin groups: %d — domain secret replication possible.", dcsync),
			Remediation: "Restrict replication rights to Domain Controllers only; monitor 4662.",
			Mitre:       []string{"T1003.006", "TA0006"}, Score: bhSevWeight(SevCritical),
		})
	}
	if shadow > 0 {
		findings = append(findings, bhFinding{
			ID: "BH-SHADOW-SUM", Title: "Shadow Credentials edges present",
			Severity: SevHigh, Category: "shadow-creds",
			Detail:      fmt.Sprintf("%d AddKeyCredentialLink edges — PKINIT impersonation path.", shadow),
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
	res.Stats["owned"] = strconv.Itoa(len(findOwnedPrincipals(g)))
	res.Stats["start_principals"] = strconv.Itoa(len(starts))
	res.Stats["paths_found"] = strconv.Itoa(len(paths))
	if len(paths) > 0 {
		res.Stats["cheapest_cost"] = strconv.Itoa(paths[0].Cost)
		res.Stats["cheapest_hops"] = strconv.Itoa(paths[0].Hops)
	}
	res.Grade = bhGrade(findings)
	if startNote != "" {
		res.Notes = append(res.Notes, startNote)
	}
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
