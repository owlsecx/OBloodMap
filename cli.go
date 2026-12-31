package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OBloodMap [ACTION] FILE [OPTIONS]        (no arguments = interactive menu)")
	u.P("DEFENSIVE / blue-team: analyses an offline BloodHound export; touches no live AD.")
	u.H("Actions")
	u.F("--analyze FILE", "Findings + grade (default)")
	u.F("--paths FILE", "Rank shortest attack paths")
	u.F("--stats FILE", "Graph node/edge statistics")
	u.F("--cut SOURCE,EDGE,TARGET", "Try FILE without this edge (repeatable, * = any)")
	u.F("--compare OLD NEW", "What changed between two exports")
	u.F("--catalog", "Edge-abuse reference")
	u.F("--demo FILE", "Write a demo graph")
	u.P("")
	u.P("FILE is a BloodHound .json, a source,edge,target .csv, a SharpHound .zip, or a folder of them.")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("-o, --save FILE", "Save as .html .txt .json .md .csv .sarif")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.P("")
	u.P("Exit status: 0 = clean, 1 = error, 2 = wrong options, 3 = HIGH/CRITICAL findings")
	u.P("             (--analyze, --paths), or new rights or exposed users (--compare).")
	u.H("Examples")
	u.E("OBloodMap 20261229_BloodHound.zip -o report.html")
	u.E(`OBloodMap --cut "HELPDESK,GenericAll,IT-ADMINS" export.json`)
	u.E(`OBloodMap --cut "*,AdminTo,DC01.CORP.LOCAL" ./sharphound/`)
	u.E("OBloodMap --compare last-month.zip today.zip -o changes.html")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		analyze, paths, stats, demo, saveFile string
		catalog, jsonOut, noCol, ver, help    bool
		compare                               bool
		cuts                                  []cutRule
	)
	fs.BoolVar(&compare, "compare", false, "")
	fs.StringVar(&saveFile, "o", "", "")
	fs.Func("cut", "", func(s string) error {
		c, err := parseCut(s)
		cuts = append(cuts, c)
		return err
	})
	fs.StringVar(&analyze, "analyze", "", "")
	fs.StringVar(&paths, "paths", "", "")
	fs.StringVar(&stats, "stats", "", "")
	fs.BoolVar(&catalog, "catalog", false, "")
	fs.StringVar(&demo, "demo", "", "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&ver, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if ver {
		fmt.Println(appName, appVersion)
		return 0
	}
	if compare {
		if len(pos) != 2 || analyze+paths+stats+demo != "" || catalog || len(cuts) > 0 {
			return cliFail("--compare needs exactly two exports: OLD NEW")
		}
		old, _, err := loadGraph(cleanPath(pos[0]))
		if err != nil {
			return cliFinish(nil, fmt.Errorf("%s: %w", pos[0], err), jsonOut, "")
		}
		now, _, err := loadGraph(cleanPath(pos[1]))
		if err != nil {
			return cliFinish(nil, fmt.Errorf("%s: %w", pos[1], err), jsonOut, "")
		}
		return cliFinish(compareReport(old, now, pos[0], pos[1]), nil, jsonOut, saveFile)
	}
	if len(cuts) > 0 && (paths+stats+demo != "" || catalog) {
		return cliFail("--cut works on one export file, without another action")
	}
	actions := pos
	for _, a := range []string{analyze, paths, stats, demo} {
		if a != "" {
			actions = append(actions, a)
		}
	}
	if catalog {
		actions = append(actions, "--catalog")
	}
	if len(actions) > 1 {
		return cliFail("one action and one file at a time, got: " + strings.Join(actions, ", "))
	}
	strong := func(r *Report) int {
		code := cliFinish(r, nil, jsonOut, saveFile)
		if code == 0 {
			for _, f := range r.Findings {
				if sevRank(f.Severity) >= 4 {
					return 3
				}
			}
		}
		return code
	}
	switch {
	case catalog:
		return cliFinish(catalogReport(), nil, jsonOut, saveFile)
	case demo != "":
		if _, err := os.Stat(cleanPath(demo)); err == nil {
			return cliFinish(nil, errors.New("file already exists, choose another name: "+demo), jsonOut, "")
		}
		if err := os.WriteFile(cleanPath(demo), demoGraph(), 0o644); err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r := newReport("Generate Demo", demo)
		r.AddHL("Written", demo)
		return cliFinish(r, nil, jsonOut, saveFile)
	case paths != "":
		g, _, err := loadGraph(cleanPath(paths))
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		return strong(pathsReport(g, paths))
	case stats != "":
		g, _, err := loadGraph(cleanPath(stats))
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		return cliFinish(statsReport(g, stats), nil, jsonOut, saveFile)
	default:
		target := analyze
		if target == "" && len(pos) > 0 {
			target = pos[0]
		}
		if target == "" {
			return cliFail("no input (try --analyze FILE, --paths FILE or --demo)")
		}
		if len(cuts) > 0 {
			g, _, err := loadGraph(cleanPath(target))
			if err != nil {
				return cliFinish(nil, err, jsonOut, "")
			}
			r, err := whatIfReport(g, target, cuts)
			return cliFinish(r, err, jsonOut, saveFile)
		}
		r, err := runAnalyze(cleanPath(target))
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		return strong(r)
	}
}

// ═══ OBloodMap AD attack-path engine (BloodHound JSON/CSV parser, graph, path analysis) ═══
type bhFinding struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Category    string   `json:"category"`
	Detail      string   `json:"detail"`
	Evidence    string   `json:"evidence"`
	Remediation string   `json:"remediation"`
	Mitre       []string `json:"mitre"`
	Score       int      `json:"score"`
	Ref         string   `json:"ref,omitempty"`
}

// Section is a titled block of lines used by HOW TO USE and catalog views.
type Section struct {
	Title string
	Lines []string
}

// MenuItem is one interactive action in the TUI.
type MenuItem struct {
	Label  string
	Action func()
}

// bhResult is the full output of a domain analysis or demo run.
type bhResult struct {
	Target   string            `json:"target"`
	Tool     string            `json:"tool"`
	When     string            `json:"when"`
	Findings []bhFinding       `json:"findings"`
	Stats    map[string]string `json:"stats"`
	Grade    string            `json:"grade"`
	Notes    []string          `json:"notes,omitempty"`
}
