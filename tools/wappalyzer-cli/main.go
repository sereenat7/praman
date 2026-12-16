// wappalyzer-cli: offline technology fingerprinting for praman (PRD T3.1).
//
// Usage: wappalyzer-cli <capture.json>
//
// Reads one captured HTTP response written by intel.fingerprint.wappalyzer_input:
//
//	{"url": "...", "headers": {"server": ["nginx/1.24.0"]}, "body": "<html>..."}
//
// and prints {"technologies": [{"name", "version", "categories"}]} to stdout.
// It performs no network I/O: wappalyzergo only matches the bytes it is given,
// which is what keeps fingerprinting passive for au.bank.in captures.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

type capture struct {
	URL     string              `json:"url"`
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"`
}

type technology struct {
	Name       string   `json:"name"`
	Version    string   `json:"version,omitempty"`
	Categories []string `json:"categories"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: wappalyzer-cli <capture.json>")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read capture: %v\n", err)
		os.Exit(1)
	}
	var c capture
	if err := json.Unmarshal(raw, &c); err != nil {
		fmt.Fprintf(os.Stderr, "parse capture: %v\n", err)
		os.Exit(1)
	}
	client, err := wappalyzer.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "load fingerprints: %v\n", err)
		os.Exit(1)
	}
	found := client.FingerprintWithInfo(c.Headers, []byte(c.Body))
	out := make([]technology, 0, len(found))
	for name, info := range found {
		product, version := name, ""
		// wappalyzergo reports versions as "Product:1.2.3".
		if i := strings.LastIndex(name, ":"); i > 0 {
			product, version = name[:i], name[i+1:]
		}
		categories := info.Categories
		if categories == nil {
			categories = []string{}
		}
		out = append(out, technology{Name: product, Version: version, Categories: categories})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{"technologies": out}); err != nil {
		fmt.Fprintf(os.Stderr, "write output: %v\n", err)
		os.Exit(1)
	}
}
