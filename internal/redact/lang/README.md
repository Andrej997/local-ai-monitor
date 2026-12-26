# Language packs for redaction

Secrets and identifiers (API keys, passwords, e-mail addresses, card numbers,
IBANs, JMBGs…) are found by their shape and work in every language. Special
categories of personal data (religion, health, ethnic origin, sexual
orientation, political opinion, union membership) have no shape: they are
found by vocabulary, and the vocabulary lives here, one file per language,
not in code.

Built in: `en.yaml`, `sr.yaml`. Extra packs go in `~/.monitor/redact/<code>.yaml`;
a pack there with the code of a built-in one replaces it.
`capture.languages: [en, sr]` in `config.yaml` limits which packs are used
(default: all).

```sh
monitor redact --show en > ~/.monitor/redact/de.yaml   # start from a built-in pack
monitor redact --list                                  # which packs are loaded
monitor redact "Sie ist Jüdin und hat Diabetes"        # try it
```

## Format

```yaml
language: de            # code; defaults to the file name
name: Deutsch

fold:                   # optional: letters mapped before matching words
  ß: ss                 # (e.g. Cyrillic to Latin in sr.yaml)

define:                 # optional: {NAME} in words and patterns is replaced
  S: '(?:e|en|er|es)?'

categories:             # category → words
  religion:
    words:              # RE2 regexps, each matching one whole word
      - katholi\pL*
      - jud\pL*
    case_words: [AIDS]  # exact, case-sensitive words
  health:
    words: [diabet\pL*]

phrases:                # what one word cannot say
  - kind: political
    triggers: [gewählt] # lowercase text that must occur; the regexp runs only then
    pattern: '(?i)habe\s+([\pL\-]{2,})\s+gewählt'   # submatch 1 is replaced (whole match if none)

keys: [religionszugehörigkeit]   # JSON field names whose value is redacted whole
```

How words are matched: the text is split into words, each word is lowercased,
mapped with `fold`, and then Latin letters with diacritics are reduced to
their base letter (é→e, ü→u, š→s, ł→l…) for every language. So write words
in lowercase without diacritics. Category names are lowercase letters and
dashes; they appear in the stored text as `[REDACTED:<category>]`.

A pack with a mistake stops `monitor serve` with a message naming the file
and the word. The MCP wrapper and the Claude Code hook log it and use the
built-in packs instead, so an agent never stops over it.
