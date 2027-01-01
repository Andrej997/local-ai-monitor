// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
	"github.com/Andrej997/local-ai-monitor/internal/suggest"
)

func policySuggest(args []string) int {
	fs := flag.NewFlagSet("policy suggest", flag.ContinueOnError)
	path := fs.String("policy", config.PolicyPath(), "policy file the rules go into")
	days := fs.Int("days", 7, "learn from the calls of the last N days")
	only := fs.String("only", "", "comma-separated groups to propose: "+strings.Join(suggest.Groups, ", ")+" (default: all)")
	asJSON := fs.Bool("json", false, "print the suggestions as JSON")
	write := fs.Bool("write", false, "add the rules to the end of the policy file (a backup is kept)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: monitor policy suggest [--days 7] [--only hosts,writes,tools,models] [--json] [--write]")
		fmt.Fprintln(os.Stderr, "Proposes rules from what the agents did: anything they did not do asks first.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	groups := map[string]bool{}
	for _, g := range strings.Split(*only, ",") {
		if g = strings.TrimSpace(g); g == "" {
			continue
		}
		if !validGroup(g) {
			fmt.Fprintf(os.Stderr, "unknown group %q (%s)\n", g, strings.Join(suggest.Groups, ", "))
			return 2
		}
		groups[g] = true
	}
	if *days < 1 || *days > 90 {
		fmt.Fprintln(os.Stderr, "--days must be between 1 and 90")
		return 2
	}
	p, err := policy.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "INVALID:", err)
		return 1
	}
	settings, err := config.LoadSettings()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	configureProtection(settings, *path)
	st, err := sqlite.Open(config.DBPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot open the event store:", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	since := time.Now().Add(-time.Duration(*days) * 24 * time.Hour)
	rep, err := suggest.Build(ctx, st, suggest.Options{Since: since, Only: groups, Policy: p})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if len(rep.Suggestions) > 0 {
		if _, err := suggest.Check(ctx, st, p, rep, since, 1); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}

	if *asJSON && !*write {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			*suggest.Report
			YAML string `json:"yaml"`
			Days int    `json:"days"`
		}{rep, rep.YAML(), *days})
		return 0
	}

	fmt.Printf("Learned from %d calls of the last %d days", rep.Calls, *days)
	if rep.More {
		fmt.Print(" (the oldest ones only: there are more)")
	}
	fmt.Println()
	for _, n := range rep.Notes {
		fmt.Println("  note:", n)
	}
	if len(rep.Suggestions) == 0 {
		fmt.Println("\nNo rules to suggest.")
		return 0
	}
	for _, s := range rep.Suggestions {
		fmt.Printf("\n[%s] %s\n  %s\n", s.ID, s.Title, s.Why)
		for i, e := range s.Evidence {
			if i == 12 {
				fmt.Printf("    … and %d more\n", len(s.Evidence)-i)
				break
			}
			fmt.Printf("    %-48s %s\n", short(e.Value, 48), callCount(e.Calls))
		}
		if s.Note != "" {
			fmt.Println("  " + s.Note)
		}
		fmt.Printf("  Over the same days these rules would have asked about %s.\n", callCount(s.Asks))
	}
	fmt.Printf("\nIn all, %d of %d replayed calls would have been asked about.\n", rep.Asks, rep.Calls)
	fmt.Println("\nRules (they go after your rules, so yours still win):")
	fmt.Println()
	fmt.Print(rep.YAML())

	if !*write {
		fmt.Printf("\nTo add them to %s: monitor policy suggest --write", tildify(*path))
		if *only != "" {
			fmt.Printf(" --only %s", *only)
		}
		if *days != 7 {
			fmt.Printf(" --days %d", *days)
		}
		fmt.Println()
		return 0
	}
	backup, err := writeLearned(*path, rep.YAML())
	if err != nil {
		fmt.Fprintln(os.Stderr, "\nnot written:", err)
		return 1
	}
	fmt.Printf("\nAdded to %s", tildify(*path))
	if backup != "" {
		fmt.Printf(" (backup: %s)", tildify(backup))
	}
	fmt.Println(". The change applies within a second.")
	if p.Source == "" {
		fmt.Println("The new policy is in dry-run mode: nothing is asked yet. Switch to enforce once it looks right.")
	} else if p.Mode == policy.ModeDryRun {
		fmt.Println("The policy is in dry-run mode: the rules are only recorded until you switch to enforce.")
	}
	return 0
}

func callCount(n int) string {
	if n == 1 {
		return "1 call"
	}
	return fmt.Sprintf("%d calls", n)
}

func validGroup(g string) bool {
	for _, x := range suggest.Groups {
		if g == x {
			return true
		}
	}
	return false
}

// writeLearned adds the learned rules to the policy file, keeping a backup
// of the old file in $MONITOR_HOME/backups.
func writeLearned(path, fragment string) (backup string, err error) {
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	out, err := suggest.Append(string(old), fragment)
	if err != nil {
		return "", err
	}
	perm := fs.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		perm = fi.Mode().Perm()
		dir := filepath.Join(config.Home(), "backups")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		backup = filepath.Join(dir, "policy-"+time.Now().Format("20060102-150405.000")+".yaml")
		if err := os.WriteFile(backup, old, 0o600); err != nil {
			return "", err
		}
	} else if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".monitor-*")
	if err != nil {
		return backup, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(out); err != nil {
		tmp.Close()
		return backup, err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return backup, err
	}
	if err := tmp.Close(); err != nil {
		return backup, err
	}
	return backup, os.Rename(tmp.Name(), path)
}
