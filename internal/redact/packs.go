// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package redact

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Built-in language packs. A pack in Options.Dir with the same language
// code replaces the built-in one.
//
//go:embed lang/*.yaml
var builtinPacks embed.FS

// Options select the language packs.
type Options struct {
	// Languages are the pack codes to use ("en", "sr"); empty uses every
	// pack found.
	Languages []string
	// Dir holds extra packs (<code>.yaml); "" or a missing folder adds none.
	Dir string
}

// PackInfo describes an available language pack.
type PackInfo struct {
	Language string // code, e.g. "sr"
	Name     string // e.g. "Srpski"
	Source   string // "built-in" or the file path
	Active   bool
}

// Configure loads and compiles the selected language packs and makes them
// the ones in use. On error the packs in use do not change.
func Configure(o Options) error {
	set, err := loadPacks(o)
	if err != nil {
		return err
	}
	active.Store(set)
	return nil
}

// Packs lists the available language packs for these options.
func Packs(o Options) ([]PackInfo, error) {
	raw, err := readPacks(o.Dir)
	if err != nil {
		return nil, err
	}
	want := wanted(o.Languages)
	var out []PackInfo
	for _, r := range raw {
		out = append(out, PackInfo{Language: r.Language, Name: r.Name, Source: r.source, Active: want == nil || want[r.Language]})
	}
	return out, nil
}

// BuiltinPack returns the file of a built-in pack, to copy as a template.
func BuiltinPack(language string) ([]byte, bool) {
	b, err := builtinPacks.ReadFile("lang/" + language + ".yaml")
	return b, err == nil
}

// ActiveLanguages returns the codes of the packs in use.
func ActiveLanguages() []string {
	var out []string
	for _, p := range active.Load().packs {
		out = append(out, p.language)
	}
	return out
}

// rawPack is a language pack file as written.
type rawPack struct {
	Language   string            `yaml:"language"`
	Name       string            `yaml:"name"`
	Fold       map[string]string `yaml:"fold"`
	Define     map[string]string `yaml:"define"`
	Categories map[string]struct {
		Words     []string `yaml:"words"`
		CaseWords []string `yaml:"case_words"`
	} `yaml:"categories"`
	Phrases []struct {
		Kind     string   `yaml:"kind"`
		Triggers []string `yaml:"triggers"`
		Pattern  string   `yaml:"pattern"`
	} `yaml:"phrases"`
	Keys []string `yaml:"keys"`
	// Injection phrases read like instructions to an AI model; they are
	// searched for in tool results (prompt injection), never redacted.
	Injection []struct {
		Kind     string   `yaml:"kind"`
		Triggers []string `yaml:"triggers"`
		Pattern  string   `yaml:"pattern"`
	} `yaml:"injection"`

	source string
}

type lexicon struct {
	kind  string
	words *regexp.Regexp // matches one folded word whole
}

type phrase struct {
	triggers []string // lowercase substrings; the regexp runs only if one is present
	pattern
}

type pack struct {
	language  string
	fold      map[rune]string
	lexicons  []lexicon
	phrases   []phrase
	injection []phrase
}

type packSet struct {
	packs     []*pack
	caseWords map[string]string // exact, case-sensitive word → kind
	keys      *regexp.Regexp    // field names holding a category; nil if none
}

var (
	langCode = regexp.MustCompile(`^[a-z]{2,3}(?:-[a-z0-9]+)?$`)
	kindName = regexp.MustCompile(`^[a-z][a-z\-]*$`)
	defineRE = regexp.MustCompile(`\{([A-Za-z_]+)\}`)
)

func wanted(langs []string) map[string]bool {
	if len(langs) == 0 {
		return nil
	}
	m := map[string]bool{}
	for _, l := range langs {
		m[strings.ToLower(strings.TrimSpace(l))] = true
	}
	return m
}

// readPacks parses the built-in packs, then those in dir (which replace a
// built-in pack of the same language), sorted by language code.
func readPacks(dir string) ([]*rawPack, error) {
	byLang := map[string]*rawPack{}
	add := func(name, source string, data []byte) error {
		var r rawPack
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&r); err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		r.source = source
		if r.Language == "" {
			r.Language = strings.TrimSuffix(name, filepath.Ext(name))
		}
		if !langCode.MatchString(r.Language) {
			return fmt.Errorf("%s: language %q: use a code such as en, sr or pt-br", source, r.Language)
		}
		byLang[r.Language] = &r
		return nil
	}
	entries, _ := fs.ReadDir(builtinPacks, "lang")
	for _, e := range entries {
		data, err := builtinPacks.ReadFile("lang/" + e.Name())
		if err != nil {
			return nil, err
		}
		if err := add(e.Name(), "built-in", data); err != nil {
			return nil, err
		}
	}
	if dir != "" {
		files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			if err := add(filepath.Base(f), f, data); err != nil {
				return nil, err
			}
		}
	}
	out := make([]*rawPack, 0, len(byLang))
	for _, r := range byLang {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Language < out[j].Language })
	return out, nil
}

func loadPacks(o Options) (*packSet, error) {
	raw, err := readPacks(o.Dir)
	if err != nil {
		return nil, err
	}
	want := wanted(o.Languages)
	found := map[string]bool{}
	set := &packSet{caseWords: map[string]string{}}
	var keys []string
	for _, r := range raw {
		found[r.Language] = true
		if want != nil && !want[r.Language] {
			continue
		}
		p, k, err := compile(r, set.caseWords)
		if err != nil {
			return nil, fmt.Errorf("%s (%s): %w", r.Language, r.source, err)
		}
		set.packs = append(set.packs, p)
		keys = append(keys, k...)
	}
	var missing []string
	for l := range want {
		if !found[l] {
			missing = append(missing, l)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("no language pack for %s (built in: en, sr; add one as <code>.yaml in %s)", strings.Join(missing, ", "), dirOr(o.Dir))
	}
	if len(keys) > 0 {
		re, err := regexp.Compile(`(?i)^(?:[a-z0-9]+[_\-])*(?:` + strings.Join(keys, "|") + `)$`)
		if err != nil {
			return nil, fmt.Errorf("keys: %w", err)
		}
		set.keys = re
	}
	return set, nil
}

func dirOr(dir string) string {
	if dir == "" {
		return "~/.monitor/redact"
	}
	return dir
}

// compile turns one pack into matchers. Case-sensitive words go into the
// shared map; the pack's key patterns are returned.
func compile(r *rawPack, caseWords map[string]string) (*pack, []string, error) {
	p := &pack{language: r.Language}
	if len(r.Fold) > 0 {
		p.fold = map[rune]string{}
		for from, to := range r.Fold {
			if utf8.RuneCountInString(from) != 1 {
				return nil, nil, fmt.Errorf("fold: %q must be a single letter", from)
			}
			rn, _ := utf8.DecodeRuneInString(strings.ToLower(from))
			p.fold[rn] = to
		}
	}
	expand := func(s string) string {
		return defineRE.ReplaceAllStringFunc(s, func(m string) string {
			if v, ok := r.Define[m[1:len(m)-1]]; ok {
				return v
			}
			return m // not a macro: leave regexp repetition like {2,} alone
		})
	}
	kinds := make([]string, 0, len(r.Categories))
	for k := range r.Categories {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, kind := range kinds {
		c := r.Categories[kind]
		if !kindName.MatchString(kind) {
			return nil, nil, fmt.Errorf("category %q: use lowercase letters and dashes", kind)
		}
		if len(c.Words) > 0 {
			alts := make([]string, 0, len(c.Words))
			for _, w := range c.Words {
				e := expand(w)
				if _, err := regexp.Compile(e); err != nil {
					return nil, nil, fmt.Errorf("%s: word %q: %w", kind, w, err)
				}
				alts = append(alts, e)
			}
			re, err := regexp.Compile(`^(?:` + strings.Join(alts, "|") + `)$`)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", kind, err)
			}
			p.lexicons = append(p.lexicons, lexicon{kind: kind, words: re})
		}
		for _, w := range c.CaseWords {
			caseWords[w] = kind
		}
	}
	for i, ph := range r.Phrases {
		if !kindName.MatchString(ph.Kind) {
			return nil, nil, fmt.Errorf("phrase %d: kind %q: use lowercase letters and dashes", i+1, ph.Kind)
		}
		if len(ph.Triggers) == 0 {
			return nil, nil, fmt.Errorf("phrase %d: give at least one trigger (a lowercase word the text must contain)", i+1)
		}
		re, err := regexp.Compile(expand(ph.Pattern))
		if err != nil {
			return nil, nil, fmt.Errorf("phrase %d: %w", i+1, err)
		}
		group := 0
		if re.NumSubexp() > 0 {
			group = 1
		}
		trig := make([]string, len(ph.Triggers))
		for j, t := range ph.Triggers {
			trig[j] = strings.ToLower(t)
		}
		p.phrases = append(p.phrases, phrase{triggers: trig, pattern: pattern{kind: ph.Kind, re: re, group: group}})
	}
	for i, ph := range r.Injection {
		if !kindName.MatchString(ph.Kind) {
			return nil, nil, fmt.Errorf("injection %d: kind %q: use lowercase letters and dashes", i+1, ph.Kind)
		}
		if len(ph.Triggers) == 0 {
			return nil, nil, fmt.Errorf("injection %d: give at least one trigger (a lowercase word the text must contain)", i+1)
		}
		re, err := regexp.Compile(expand(ph.Pattern))
		if err != nil {
			return nil, nil, fmt.Errorf("injection %d: %w", i+1, err)
		}
		trig := make([]string, len(ph.Triggers))
		for j, t := range ph.Triggers {
			trig[j] = strings.ToLower(t)
		}
		p.injection = append(p.injection, phrase{triggers: trig, pattern: pattern{kind: ph.Kind, re: re}})
	}
	for _, k := range r.Keys {
		if _, err := regexp.Compile(k); err != nil {
			return nil, nil, fmt.Errorf("key %q: %w", k, err)
		}
	}
	if len(p.lexicons) == 0 && len(p.phrases) == 0 && len(r.Keys) == 0 && len(r.Categories) == 0 && len(p.injection) == 0 {
		return nil, nil, errors.New("the pack has no categories, phrases, keys or injection phrases")
	}
	return p, r.Keys, nil
}

// InjectionHit is text that a language pack's injection phrases matched.
type InjectionHit struct {
	Kind  string // e.g. "override"
	Match string // the matched text
	Start int    // byte offset in the searched text
}

// Injection searches text with the injection phrases of the packs in use.
// It returns at most one hit per kind and pack, in pack order.
func Injection(text string) []InjectionHit {
	set := active.Load()
	if set == nil || text == "" {
		return nil
	}
	lower := ""
	var out []InjectionHit
	for _, p := range set.packs {
		for _, ph := range p.injection {
			if lower == "" {
				lower = strings.ToLower(text)
			}
			if !containsAny(lower, ph.triggers) {
				continue
			}
			if loc := ph.re.FindStringIndex(text); loc != nil {
				out = append(out, InjectionHit{Kind: ph.kind, Match: text[loc[0]:loc[1]], Start: loc[0]})
			}
		}
	}
	return out
}

func containsAny(s string, subs []string) bool {
	for _, t := range subs {
		if strings.Contains(s, t) {
			return true
		}
	}
	return false
}
