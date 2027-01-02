package main

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime"

	"github.com/auditscan-sh/mcpproof/internal/version"
)

type aboutInfo struct {
	Name        string `json:"name"`
	Product     string `json:"product"`
	Description string `json:"description"`
	Version     string `json:"version"`
	Go          string `json:"go"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Author      string `json:"author"`
	URL         string `json:"url"`
	Source      string `json:"source"`
	License     string `json:"license"`
	LicenseURL  string `json:"license_url"`
	Copyright   string `json:"copyright"`
}

func currentAboutInfo() aboutInfo {
	return aboutInfo{
		Name:        version.Name,
		Product:     version.Product,
		Description: version.Description,
		Version:     version.Version,
		Go:          runtime.Version(),
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		Author:      version.Author,
		URL:         version.URL,
		Source:      version.SourceURL,
		License:     version.License,
		LicenseURL:  version.LicenseURL,
		Copyright:   version.Copyright,
	}
}

func runAbout(args []string, stdout, stderr io.Writer) int {
	asJSON := false
	for _, arg := range args {
		switch arg {
		case "--json":
			asJSON = true
		case "-h", "--help":
			writeAboutUsage(stdout)
			return exitSuccess
		default:
			fmt.Fprintf(stderr, "mcpproof: about: unexpected argument %q\n", arg)
			writeAboutUsage(stderr)
			return exitUsage
		}
	}
	info := currentAboutInfo()
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(info); err != nil {
			fmt.Fprintf(stderr, "mcpproof: about: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	fmt.Fprintf(stdout, "%s\n%s\n\n", info.Product, info.Description)
	fmt.Fprintf(stdout, "Version:   %s (%s/%s, %s)\n", info.Version, info.OS, info.Arch, info.Go)
	fmt.Fprintf(stdout, "Created by %s\n", info.Author)
	fmt.Fprintf(stdout, "Website:   %s\n", info.URL)
	fmt.Fprintf(stdout, "Source:    %s\n", info.Source)
	fmt.Fprintf(stdout, "License:   %s (%s)\n", info.License, info.LicenseURL)
	fmt.Fprintf(stdout, "Copyright: %s\n\n", info.Copyright)
	fmt.Fprintln(stdout, "Third-party notices are in THIRD-PARTY-NOTICES.md in the source distribution.")
	return exitSuccess
}

func writeAboutUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof about [--json]

Print project, version, author, website, source and license information.

Flags:
  --json      Print one JSON object
  -h, --help  Show this help
`)
	writeHelpFooter(w)
}

func writeHelpFooter(w io.Writer) {
	fmt.Fprintf(w, "\n%s %s · Created by %s · %s · %s\n", version.Product, version.Version, version.Author, version.URL, version.License)
	fmt.Fprintln(w, `Run "mcpproof about" for project and license information.`)
}
