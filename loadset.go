package main

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxInputBytes = 1 << 30 // per file, against archives that unpack without end

// loadGraph reads one export file, a folder of them, or a SharpHound .zip.
func loadGraph(path string) (*bhGraph, string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, "", err
	}
	if st.IsDir() {
		return loadFolder(path)
	}
	if strings.EqualFold(filepath.Ext(path), ".zip") {
		return loadArchive(path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	g := newBHGraph()
	kind, err := readInto(g, b)
	if err != nil {
		return nil, "", err
	}
	if len(g.Nodes) == 0 && len(g.Edges) == 0 {
		return nil, "", errNothingParsed
	}
	return g, kind, nil
}

var errNothingParsed = errors.New("no nodes/edges parsed — expect BloodHound JSON or a source,edge,target CSV")

// readInto adds the content of one file to the graph.
func readInto(g *bhGraph, b []byte) (kind string, err error) {
	text := strings.TrimPrefix(string(b), "\ufeff") // SharpHound writes a BOM
	if looksCSV(text) {
		return "edge CSV", parseEdgeCSV(g, text)
	}
	return "BloodHound JSON", parseBloodHoundJSON(g, text)
}

func isGraphFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".json", ".ndjson", ".jsonl", ".csv":
		return !strings.HasPrefix(filepath.Base(name), ".")
	}
	return false
}

func loadFolder(dir string) (*bhGraph, string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, "", err
	}
	set := loadSet{g: newBHGraph()}
	for _, e := range entries {
		if e.IsDir() || !isGraphFile(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		set.add(e.Name(), b, err)
	}
	return set.done("folder")
}

func loadArchive(path string) (*bhGraph, string, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	defer zr.Close()
	set := loadSet{g: newBHGraph()}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !isGraphFile(f.Name) {
			continue
		}
		b, err := readZipEntry(f)
		set.add(f.Name, b, err)
	}
	return set.done("zip")
}

func readZipEntry(f *zip.File) ([]byte, error) {
	if f.Flags&1 != 0 {
		return nil, errors.New("password-protected, unpack it first")
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, maxInputBytes+1))
	if err == nil && len(b) > maxInputBytes {
		err = errors.New("larger than 1 GB unpacked")
	}
	return b, err
}

// loadSet merges several files into one graph and remembers which failed.
type loadSet struct {
	g    *bhGraph
	read int
}

func (s *loadSet) add(name string, b []byte, err error) {
	if err == nil {
		_, err = readInto(s.g, b)
	}
	if err != nil {
		s.g.Skipped = append(s.g.Skipped, name+": "+err.Error())
		return
	}
	s.read++
}

func (s *loadSet) done(what string) (*bhGraph, string, error) {
	if len(s.g.Nodes) == 0 && len(s.g.Edges) == 0 {
		if len(s.g.Skipped) > 0 {
			return nil, "", errors.New(strings.Join(s.g.Skipped, "; "))
		}
		return nil, "", fmt.Errorf("the %s has no BloodHound .json or edge .csv file with data", what)
	}
	return s.g, fmt.Sprintf("%s, %d file(s)", what, s.read), nil
}
