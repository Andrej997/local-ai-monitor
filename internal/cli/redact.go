// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/redact"
)

// runRedact shows what redaction does to a text, and lists the language
// packs: a way to try a pack before relying on it.
func runRedact(args []string) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	list := fs.Bool("list", false, "list the language packs and exit")
	show := fs.String("show", "", "print a built-in pack (en, sr), to copy as a template for a new language")
	langs := fs.String("lang", "", "language packs to use, e.g. en,sr (default: capture.languages, or all)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: monitor redact [--lang en,sr] [TEXT...]   (reads stdin without TEXT)")
		fmt.Fprintln(os.Stderr, "       monitor redact --list")
		fmt.Fprintln(os.Stderr, "       monitor redact --show en > ~/.monitor/redact/de.yaml   (then edit it)")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *show != "" {
		b, ok := redact.BuiltinPack(*show)
		if !ok {
			fmt.Fprintf(os.Stderr, "no built-in pack %q (built in: en, sr)\n", *show)
			return 1
		}
		os.Stdout.Write(b)
		return 0
	}
	settings, err := config.LoadSettings()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *langs != "" {
		settings.RedactLanguages = strings.Split(*langs, ",")
	}
	opts := redact.Options{Languages: settings.RedactLanguages, Dir: config.RedactDir()}
	if *list {
		packs, err := redact.Packs(opts)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		for _, p := range packs {
			mark := " "
			if p.Active && settings.SensitiveCategories {
				mark = "*"
			}
			fmt.Printf("%s %-6s %-12s %s\n", mark, p.Language, p.Name, p.Source)
		}
		fmt.Printf("\n* in use. Add a language: monitor redact --show en > %s/<code>.yaml, then edit it.\n", config.RedactDir())
		if !settings.SensitiveCategories {
			fmt.Println("Special categories are off (capture.sensitive_categories: false); only secrets and identifiers are redacted.")
		}
		return 0
	}
	if err := configureRedaction(settings); err != nil {
		fmt.Fprintln(os.Stderr, "redaction:", err)
		return 1
	}
	text := strings.Join(fs.Args(), " ")
	if fs.NArg() == 0 {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		text = string(b)
	}
	fmt.Println(strings.TrimRight(redact.String(text), "\n"))
	return 0
}
