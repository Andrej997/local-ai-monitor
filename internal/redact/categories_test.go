// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCategoriesRedact(t *testing.T) {
	cases := map[string]struct{ in, kind, gone string }{
		"religion sr":      {"Ja sam katolik", "religion", "katolik"},
		"religion cyr":     {"Ја сам православац.", "religion", "православац"},
		"religion diacr":   {"On je hrišćanin", "religion", "hrišćanin"},
		"religion en":      {"I'm a practicing Muslim, by the way", "religion", "Muslim"},
		"atheist":          {"she is an atheist", "religion", "atheist"},
		"health sr":        {"Imam dijabetes tipa 2", "health", "dijabetes"},
		"health inflected": {"lečim se od depresije", "health", "depresije"},
		"health en":        {"I was diagnosed with cancer", "health", "cancer"},
		"pregnant":         {"moja žena je trudna", "health", "trudna"},
		"hiv":              {"he is HIV positive", "health", "HIV"},
		"ethnicity noun":   {"Ja sam Srbin, a ona je Mađarica", "ethnicity", "Mađarica"},
		"ethnicity plural": {"Romi u Novom Sadu", "ethnicity", "Romi"},
		"nationality":      {"nacionalnost: hrvatska", "ethnicity", "hrvatska"},
		"nationality json": {`{"note":"nationality: Serbian"}`, "ethnicity", "Serbian"},
		"orientation sr":   {"Ja sam gej", "orientation", " gej"},
		"orientation en":   {"she is bisexual", "orientation", "bisexual"},
		"vote sr":          {"glasao sam za Zelene", "political", "Zelene"},
		"vote en":          {"I voted for Labour", "political", "Labour"},
		"party member":     {"član stranke Napred Srbijo", "political", "Napred"},
		"union":            {"ja sam član sindikata", "union", "sindikata"},
		"union aux":        {"i član sam sindikata", "union", "sindikata"},
		"party aux":        {"član je stranke Zeleni", "political", "Zeleni"},
	}
	for name, c := range cases {
		got := String(c.in)
		if strings.Contains(got, c.gone) || !strings.Contains(got, Mark(c.kind)) {
			t.Errorf("%s: %q -> %q (want %s, without %q)", name, c.in, got, Mark(c.kind), c.gone)
		}
	}
}

func TestCategoriesKeepOrdinaryText(t *testing.T) {
	for _, in := range []string{
		"odgovaraj na srpskom jeziku",
		"putujem u Hrvatsku i Mađarsku",
		"gejming laptop za gejmere",
		"this aids debugging",
		"func handleRomFile(rom []byte) error",
		"the transaction was aborted",
		"run go test ./... and deploy to Serbia",
		"[REDACTED:secret] and [REDACTED:jmbg]",
	} {
		if got := String(in); got != in {
			t.Errorf("%q changed to %q", in, got)
		}
	}
}

func TestCategoryKeys(t *testing.T) {
	v := Value(map[string]any{"religion": "Catholic", "user": map[string]any{"health_condition": "x", "name": "Ana"}})
	b, _ := json.Marshal(v)
	if s := string(b); strings.Contains(s, "Catholic") || strings.Contains(s, `"x"`) || !strings.Contains(s, "Ana") {
		t.Errorf("got %s", s)
	}
}

func TestCategoriesOff(t *testing.T) {
	SetCategories(false)
	defer SetCategories(true)
	if got := String("Ja sam katolik"); got != "Ja sam katolik" {
		t.Errorf("redacted while off: %q", got)
	}
	v := Value(map[string]any{"religion": "Catholic"})
	if m := v.(map[string]any); m["religion"] != "Catholic" {
		t.Errorf("key redacted while off: %v", m)
	}
	if got := String("lozinka je Tajna123"); strings.Contains(got, "Tajna123") {
		t.Errorf("secrets must stay redacted: %q", got)
	}
}

func BenchmarkString64K(b *testing.B) {
	s := strings.Repeat("Run go test ./... then deploy; the handler returns an error if the file is missing. ", 780)
	b.SetBytes(int64(len(s)))
	for i := 0; i < b.N; i++ {
		String(s)
	}
}

func BenchmarkString64KNoCategories(b *testing.B) {
	SetCategories(false)
	defer SetCategories(true)
	BenchmarkString64K(b)
}
