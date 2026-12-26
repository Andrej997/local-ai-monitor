// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package redact

import (
	"regexp"
	"strings"
	"sync/atomic"
	"unicode"
)

// Special categories of personal data (GDPR art. 9): religion, health,
// ethnic origin, sexual orientation, political opinion, trade-union
// membership. Unlike secrets they have no shape, so they are found by
// vocabulary. The vocabulary is not code: it comes from language packs
// (lang/*.yaml, built in, plus ~/.monitor/redact/*.yaml), so a language is
// added by writing a file. The matched word or phrase is replaced, not the
// sentence: "ja sam katolik" becomes "ja sam [REDACTED:religion]".
//
// A word list misses paraphrase and over-redacts the odd neutral use
// ("bipolar transistor"); over-redacting is the safe side.

var categoriesOn atomic.Bool

// active is the compiled set of language packs in use.
var active atomic.Pointer[packSet]

func init() {
	categoriesOn.Store(true)
	set, err := loadPacks(Options{})
	if err != nil {
		panic("redact: built-in language packs: " + err.Error())
	}
	active.Store(set)
}

// SetCategories turns redaction of special categories on or off (on by
// default).
func SetCategories(on bool) { categoriesOn.Store(on) }

// CategoriesOn reports whether special categories are redacted.
func CategoriesOn() bool { return categoriesOn.Load() }

// CategoryKey reports whether a field name holds a special category
// ({"religion": "..."}), whose value is then redacted whole.
func CategoryKey(k string) bool {
	if !categoriesOn.Load() {
		return false
	}
	set := active.Load()
	return set.keys != nil && set.keys.MatchString(k)
}

var (
	wordRE = regexp.MustCompile(`[\pL\pM]+`)
	markRE = regexp.MustCompile(`\[REDACTED:[a-z\-]+\]`)
)

// categories redacts special-category words and phrases in s.
func categories(s string) string {
	set := active.Load()
	if len(set.packs) == 0 {
		return s
	}
	lower := strings.ToLower(s)
	for _, p := range set.packs {
		for _, ph := range p.phrases {
			for _, t := range ph.triggers {
				if strings.Contains(lower, t) {
					s = replaceFunc(s, ph.pattern)
					break
				}
			}
		}
	}
	idx := wordRE.FindAllStringIndex(s, -1)
	if idx == nil {
		return s
	}
	marks := markRE.FindAllStringIndex(s, -1)
	cache := map[string]string{}
	var b strings.Builder
	last := 0
	for _, m := range idx {
		for len(marks) > 0 && marks[0][1] <= m[0] {
			marks = marks[1:]
		}
		if len(marks) > 0 && marks[0][0] <= m[0] {
			continue // inside "[REDACTED:kind]"
		}
		w := s[m[0]:m[1]]
		kind, seen := cache[w]
		if !seen {
			kind = set.lookup(w)
			cache[w] = kind
		}
		if kind == "" {
			continue
		}
		b.WriteString(s[last:m[0]])
		b.WriteString(Mark(kind))
		last = m[1]
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// lookup returns the category of one word in any active pack, or "".
func (set *packSet) lookup(w string) string {
	if kind := set.caseWords[w]; kind != "" {
		return kind
	}
	lower := strings.ToLower(w)
	plain := fold(lower, nil)
	for _, p := range set.packs {
		f := plain
		if p.fold != nil {
			f = fold(lower, p.fold)
		}
		for _, l := range p.lexicons {
			if l.words.MatchString(f) {
				return l.kind
			}
		}
	}
	return ""
}

// fold maps a lowercased word to plain letters: first the pack's own
// mapping (transliteration such as Cyrillic to Latin), then Latin letters
// with diacritics to their base letter, and combining marks are dropped.
// The second step is the same for every language.
func fold(w string, pack map[rune]string) string {
	var b strings.Builder
	for _, r := range w {
		if t, ok := pack[r]; ok {
			b.WriteString(t)
			continue
		}
		if t, ok := latinBase[r]; ok {
			b.WriteString(t)
			continue
		}
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// latinBase maps lowercase Latin letters with diacritics to their base
// letters (precomposed forms; there is no Unicode normalizer in the
// standard library).
var latinBase = func() map[rune]string {
	m := map[rune]string{}
	for base, letters := range map[string]string{
		"a": "áàâäãåāăą", "c": "çćčĉċ", "d": "ďđ", "e": "éèêëēėęěĕ", "g": "ğĝġģ",
		"h": "ĥħ", "i": "íìîïīįıĭ", "j": "ĵ", "k": "ķ", "l": "ĺļľłŀ", "n": "ñńňņ",
		"o": "óòôöõøōőŏ", "r": "ŕřŗ", "s": "śšşșŝ", "t": "ťţțŧ", "u": "úùûüūůűųŭ",
		"w": "ŵ", "y": "ýÿŷ", "z": "źżž", "ss": "ß", "ae": "æ", "oe": "œ", "th": "þ",
	} {
		for _, r := range letters {
			m[r] = base
		}
	}
	return m
}()
