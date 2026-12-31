package main

import (
	"path/filepath"
	"strconv"
	"strings"
)

const (
	appName    = "OBloodMap"
	appVersion = "2.0.0"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "Active Directory Attack-Path Mapper"
	appModules = "Analyze │ Paths │ What If │ Compare │ Graph Stats │ Edge Catalog"
	bannerWord = "OBLOOD"
)

type Config struct {
	Rows       int    `json:"table_rows"`
	SaveDir    string `json:"save_dir"`
	Clipboard  bool   `json:"clipboard"`
	MaxHistory int    `json:"max_history"`
	UTC        bool   `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{Rows: 80, SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() { c.Rows = max(10, min(c.Rows, 5000)) }

func toolSettings() []setting {
	return []setting{
		{"Rows in tables", func() string { return strconv.Itoa(CFG.Rows) }, func() {
			CFG.Rows = askInt("Rows in tables", CFG.Rows, 10, 5000)
		}},
	}
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func looksCSV(text string) bool {
	first := strings.SplitN(strings.TrimSpace(text), "\n", 2)[0]
	return strings.Count(first, ",") >= 2 && !strings.Contains(first, "{")
}
