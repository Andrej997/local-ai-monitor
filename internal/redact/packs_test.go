// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package redact

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// configure sets packs for one test and restores the defaults after it.
func configure(t *testing.T, o Options) {
	t.Helper()
	if err := Configure(o); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Configure(Options{}) })
}

func TestOnlySelectedLanguages(t *testing.T) {
	configure(t, Options{Languages: []string{"en"}})
	if got := String("I am Catholic"); strings.Contains(got, "Catholic") {
		t.Errorf("en word kept: %q", got)
	}
	if got := String("ja sam katolik"); got != "ja sam katolik" {
		t.Errorf("sr word redacted with only en: %q", got)
	}
	if got := String("moj JMBG je 0101990710008"); strings.Contains(got, "0101990710008") {
		t.Errorf("patterns must not depend on packs: %q", got)
	}
}

func TestUserPack(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "de.yaml"), []byte(`
language: de
name: Deutsch
categories:
  religion:
    words: [katholi\pL*, jud\pL*]
  health:
    words: [diabet\pL*]
phrases:
  - kind: political
    triggers: [gewählt, gewahlt]
    pattern: '(?i)(?:habe|hat)\s+([\pL\-]{2,})\s+gew(?:ä|a)hlt'
keys: [religionszugehörigkeit]
`), 0o600)
	configure(t, Options{Dir: dir})
	for in, gone := range map[string]string{
		"Sie ist Jüdin":                  "Jüdin", // ü folded to u by the shared Latin table
		"er ist katholisch":              "katholisch",
		"ich habe Diabetes":              "Diabetes",
		"ich habe Grüne gewählt":         "Grüne",
		`{"religionszugehörigkeit":"x"}`: "",
	} {
		got := String(in)
		if gone != "" && strings.Contains(got, gone) {
			t.Errorf("%q -> %q", in, got)
		}
	}
	if v := Value(map[string]any{"religionszugehörigkeit": "evangelisch"}).(map[string]any); v["religionszugehörigkeit"] == "evangelisch" {
		t.Errorf("key from user pack not used: %v", v)
	}
	// Built-in packs stay active next to the user's.
	if got := String("ja sam katolik"); strings.Contains(got, "katolik") {
		t.Errorf("built-in sr lost: %q", got)
	}
	langs := strings.Join(ActiveLanguages(), ",")
	if langs != "de,en,sr" {
		t.Errorf("active = %s", langs)
	}
}

func TestUserPackReplacesBuiltin(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "sr.yaml"), []byte("categories:\n  religion:\n    words: [vernik\\pL*]\n"), 0o600)
	configure(t, Options{Dir: dir})
	if got := String("ja sam katolik"); got != "ja sam katolik" {
		t.Errorf("built-in sr still active: %q", got)
	}
	if got := String("on je vernik"); strings.Contains(got, "vernik") {
		t.Errorf("replacement not used: %q", got)
	}
}

func TestBadPacks(t *testing.T) {
	cases := map[string]string{
		"bad regexp":  "categories:\n  religion:\n    words: ['katol(']\n",
		"bad kind":    "categories:\n  Religion:\n    words: [x]\n",
		"no trigger":  "phrases:\n  - kind: political\n    pattern: 'x'\n",
		"typo key":    "categoris:\n  religion:\n    words: [x]\n",
		"fold string": "fold: {ab: c}\ncategories:\n  religion:\n    words: [x]\n",
		"empty":       "language: xx\n",
	}
	for name, body := range cases {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "xx.yaml"), []byte(body), 0o600)
		if err := Configure(Options{Dir: dir}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := Configure(Options{Languages: []string{"fr"}}); err == nil || !strings.Contains(err.Error(), "fr") {
		t.Errorf("unknown language: %v", err)
	}
	// A failed Configure keeps the packs in use.
	if got := String("ja sam katolik"); strings.Contains(got, "katolik") {
		t.Errorf("packs lost after a failed Configure: %q", got)
	}
}

func TestPacksList(t *testing.T) {
	list, err := Packs(Options{Languages: []string{"sr"}})
	if err != nil || len(list) != 2 || list[0].Language != "en" || list[0].Active || !list[1].Active || list[1].Name != "Srpski" {
		t.Fatalf("%+v %v", list, err)
	}
}
