<h1 align="center">🦉 OBloodMap</h1>

<p align="center"><b>Offline Active Directory Attack-Path Mapper</b><br/>
shortest paths to Domain Admins · choke-point edges to cut first · from your own data</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OAttack"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBloodMap/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only BloodHound exports from directories you are authorised to assess. OBloodMap touches no live AD. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBloodMap is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBloodMap builds the Active Directory attack graph from data you collected
(BloodHound-style exports) and answers the two questions that matter on an
engagement: *what is the shortest path from here to Domain Admin*, and *which
single edge, if removed, breaks the most paths*. It ranks choke points, grades
the exposure, and exports the findings.

---

## 💭 Why I built this

BloodHound is brilliant at showing paths, but on a real network the graph is a
hairball and the useful question is defensive: if I can only fix three things,
which edges cut the most routes to Domain Admin? I wanted a small offline tool
that takes the data I already have, computes shortest paths, and ranks the
choke-point edges by how many paths they sit on — so the remediation list writes
itself. No database, no GUI, no live domain queries. That is OBloodMap.

---

## ✨ Features

- **Shortest-path** search to Domain Admins / high-value targets
- **Choke-point edge ranking** — the edges to cut first
- BloodHound-compatible node/edge model; minimal LDIF parser for AD/LDAP data
- Edge-abuse **catalog** (how each edge type is abused) with references
- Graph statistics, findings + weighted grade
- Hash-format detectors (NTLM / Kerberos / Unix), SID/RID helpers
- Reports: TXT / JSON / Markdown / CSV / SARIF; interactive menu + CLI
- `--analyze` / `--paths` exit `3` on HIGH/CRITICAL (CI-friendly)

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBloodMap` from the
[v1.0 release](https://github.com/owlsecx/OBloodMap/releases/tag/v1.0):

```bash
chmod +x OBloodMap
./OBloodMap
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBloodMap.git
cd OBloodMap
go build -o OBloodMap .
./OBloodMap
```

---

## 🚀 Usage

```bash
OBloodMap                               # interactive menu
OBloodMap --demo graph.json             # write a demo graph
OBloodMap --analyze graph.json --json
OBloodMap --paths graph.json
OBloodMap --stats graph.json
OBloodMap --catalog                     # edge-abuse reference
```

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
analysis.go
analyze.go
app.go
banner.go
cli.go
collectors.go
config.go
demo.go
doc.go
edge_catalog.go
format.go
graph_stats_paths.go
hashfmt.go
help.go
input.go
ldif.go
main.go
model.go
modules.go
ranking.go
scoring.go
settings.go
severity_model.go
sid.go
ui.go
```

---

## 🔍 Transparency

OBloodMap is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses
only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBloodMap/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
