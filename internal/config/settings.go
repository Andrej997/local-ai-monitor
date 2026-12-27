// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Settings are the options shared by `monitor serve` and `monitor wrap`.
// Each comes from, in order of precedence: a command-line flag, an
// environment variable, $MONITOR_HOME/config.yaml, the default.
type Settings struct {
	// CaptureTools stores tool arguments and results (MCP calls and Claude
	// Code tool calls), redacted and size-limited. Off by default.
	CaptureTools bool
	// CapturePrompts stores the new messages of each LLM call and the
	// model's output, redacted. Off by default: personal data is mostly
	// in what people write, and what is not stored needs no redaction.
	CapturePrompts bool
	// RedactLanguages are the language packs used to find special
	// categories; empty uses every pack (built-in and in RedactDir()).
	RedactLanguages []string
	// MaxContentBytes limits each stored field.
	MaxContentBytes int
	// SensitiveCategories also redacts special categories of personal data
	// (religion, health, ethnicity, orientation, politics, union) in
	// captured content. On by default.
	SensitiveCategories bool
	// Retention is how long spans are kept; 0 keeps them forever.
	Retention time.Duration
	// OTLPEndpoint is an OTLP/HTTP collector base URL ("" disables export).
	OTLPEndpoint string
	OTLPHeaders  map[string]string
	// AskTimeout is how long a call waits for the developer's approval.
	AskTimeout time.Duration
	// AskNotify shows a desktop notification when a call awaits approval.
	AskNotify bool
	// HookAsk says where a Claude Code hook asks about a call under an ask
	// rule: AskInClaude (Claude Code's own prompt) or AskInWeb (the web UI).
	HookAsk string

	// InjectionScan looks for prompt injection in tool results;
	// InjectionWarn also tells the model, next to the result.
	InjectionScan bool
	InjectionWarn bool
	// SelfProtection asks before an agent changes the monitor's own files,
	// hooks or service (policy.Protection).
	SelfProtection bool
	// MaskSecrets: the LLM proxy replaces credentials (keys, tokens,
	// passwords) in a request with redaction marks before it reaches the
	// provider. Off by default: the model then cannot use them either.
	MaskSecrets bool
	// ResolveDestIP looks up the IP addresses of the hosts that tool calls
	// sent data to, shortly after each call that ran (internal/destip).
	// On by default.
	ResolveDestIP bool

	Source string // config file that was read; "" if none
}

// Defaults.
const (
	DefaultMaxContentBytes = 64 << 10
	DefaultRetention       = 30 * 24 * time.Hour
	DefaultAskTimeout      = 60 * time.Second
)

// RedactDir holds extra language packs for redaction (<code>.yaml).
func RedactDir() string { return filepath.Join(Home(), "redact") }

// SettingsPath is $MONITOR_CONFIG, or $MONITOR_HOME/config.yaml.
func SettingsPath() string {
	if p := os.Getenv("MONITOR_CONFIG"); p != "" {
		return p
	}
	return filepath.Join(Home(), "config.yaml")
}

type rawSettings struct {
	Capture struct {
		Tools               *bool    `yaml:"tools"`
		Prompts             *bool    `yaml:"prompts"`
		Content             *bool    `yaml:"content"` // old name of tools
		MaxBytes            *int     `yaml:"max_bytes"`
		SensitiveCategories *bool    `yaml:"sensitive_categories"`
		Languages           []string `yaml:"languages"`
	} `yaml:"capture"`
	Retention *string `yaml:"retention"`
	OTLP      struct {
		Endpoint string            `yaml:"endpoint"`
		Headers  map[string]string `yaml:"headers"`
	} `yaml:"otlp"`
	Ask struct {
		Timeout *string `yaml:"timeout"`
		Notify  *bool   `yaml:"notify"`
	} `yaml:"ask"`
	Hook struct {
		Ask *string `yaml:"ask"`
	} `yaml:"hook"`
	Injection struct {
		Scan *bool `yaml:"scan"`
		Warn *bool `yaml:"warn"`
	} `yaml:"injection"`
	SelfProtection *bool `yaml:"self_protection"`
	ResolveDestIP  *bool `yaml:"resolve_dest_ip"`
	LLMProxy       struct {
		MaskSecrets *bool `yaml:"mask_secrets"`
	} `yaml:"llm_proxy"`
}

// Where a Claude Code hook asks for approval.
const (
	AskInClaude = "claude"
	AskInWeb    = "web"
)

// DefaultSettings are the settings without a config file or environment.
func DefaultSettings() Settings {
	return Settings{
		MaxContentBytes:     DefaultMaxContentBytes,
		SensitiveCategories: true,
		Retention:           DefaultRetention,
		AskTimeout:          DefaultAskTimeout,
		AskNotify:           true,
		HookAsk:             AskInClaude,
		InjectionScan:       true,
		InjectionWarn:       true,
		SelfProtection:      true,
		ResolveDestIP:       true,
	}
}

// LoadSettings reads the config file (a missing file is fine) and applies
// environment variables on top. Flags are applied by the caller.
func LoadSettings() (Settings, error) {
	s := DefaultSettings()
	path := SettingsPath()
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := s.parse(data); err != nil {
			return s, fmt.Errorf("%s: %w", path, err)
		}
		s.Source = path
	case !errors.Is(err, fs.ErrNotExist):
		return s, err
	}
	return s, s.applyEnv()
}

func (s *Settings) parse(data []byte) error {
	var raw rawSettings
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	switch {
	case raw.Capture.Tools != nil:
		s.CaptureTools = *raw.Capture.Tools
	case raw.Capture.Content != nil:
		s.CaptureTools = *raw.Capture.Content
	}
	if raw.Capture.Prompts != nil {
		s.CapturePrompts = *raw.Capture.Prompts
	}
	if raw.Capture.Languages != nil {
		s.RedactLanguages = raw.Capture.Languages
	}
	if raw.Capture.MaxBytes != nil {
		if *raw.Capture.MaxBytes < 1024 {
			return errors.New("capture.max_bytes: must be at least 1024")
		}
		s.MaxContentBytes = *raw.Capture.MaxBytes
	}
	if raw.Capture.SensitiveCategories != nil {
		s.SensitiveCategories = *raw.Capture.SensitiveCategories
	}
	if raw.Retention != nil {
		d, err := ParseRetention(*raw.Retention)
		if err != nil {
			return fmt.Errorf("retention: %w", err)
		}
		s.Retention = d
	}
	if raw.OTLP.Endpoint != "" {
		s.OTLPEndpoint = raw.OTLP.Endpoint
	}
	s.OTLPHeaders = raw.OTLP.Headers
	if raw.Ask.Timeout != nil {
		d, err := ParseAskTimeout(*raw.Ask.Timeout)
		if err != nil {
			return fmt.Errorf("ask.timeout: %w", err)
		}
		s.AskTimeout = d
	}
	if raw.Hook.Ask != nil {
		switch *raw.Hook.Ask {
		case AskInClaude, AskInWeb:
			s.HookAsk = *raw.Hook.Ask
		default:
			return fmt.Errorf("hook.ask: must be %q or %q, not %q", AskInClaude, AskInWeb, *raw.Hook.Ask)
		}
	}
	if raw.Ask.Notify != nil {
		s.AskNotify = *raw.Ask.Notify
	}
	if raw.Injection.Scan != nil {
		s.InjectionScan = *raw.Injection.Scan
	}
	if raw.Injection.Warn != nil {
		s.InjectionWarn = *raw.Injection.Warn
	}
	if raw.SelfProtection != nil {
		s.SelfProtection = *raw.SelfProtection
	}
	if raw.LLMProxy.MaskSecrets != nil {
		s.MaskSecrets = *raw.LLMProxy.MaskSecrets
	}
	if raw.ResolveDestIP != nil {
		s.ResolveDestIP = *raw.ResolveDestIP
	}
	return nil
}

func (s *Settings) applyEnv() error {
	for _, e := range []struct {
		name string
		dst  *bool
	}{
		{"MONITOR_CAPTURE_CONTENT", &s.CaptureTools}, // old name of MONITOR_CAPTURE_TOOLS
		{"MONITOR_CAPTURE_TOOLS", &s.CaptureTools},
		{"MONITOR_CAPTURE_PROMPTS", &s.CapturePrompts},
		{"MONITOR_INJECTION_SCAN", &s.InjectionScan},
		{"MONITOR_INJECTION_WARN", &s.InjectionWarn},
		{"MONITOR_SELF_PROTECTION", &s.SelfProtection},
		{"MONITOR_LLM_MASK_SECRETS", &s.MaskSecrets},
		{"MONITOR_RESOLVE_DEST_IP", &s.ResolveDestIP},
	} {
		if v, ok := os.LookupEnv(e.name); ok && v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("%s: %q is not true or false", e.name, v)
			}
			*e.dst = b
		}
	}
	if v := os.Getenv("MONITOR_REDACT_LANGUAGES"); v != "" {
		s.RedactLanguages = nil
		for _, l := range strings.Split(v, ",") {
			if l = strings.TrimSpace(l); l != "" {
				s.RedactLanguages = append(s.RedactLanguages, l)
			}
		}
	}
	if v, ok := os.LookupEnv("MONITOR_REDACT_CATEGORIES"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("MONITOR_REDACT_CATEGORIES: %q is not true or false", v)
		}
		s.SensitiveCategories = b
	}
	if v := os.Getenv("MONITOR_RETENTION"); v != "" {
		d, err := ParseRetention(v)
		if err != nil {
			return fmt.Errorf("MONITOR_RETENTION: %w", err)
		}
		s.Retention = d
	}
	if v := os.Getenv("MONITOR_OTLP_ENDPOINT"); v != "" {
		s.OTLPEndpoint = v
	}
	if v := os.Getenv("MONITOR_ASK_TIMEOUT"); v != "" {
		d, err := ParseAskTimeout(v)
		if err != nil {
			return fmt.Errorf("MONITOR_ASK_TIMEOUT: %w", err)
		}
		s.AskTimeout = d
	}
	return nil
}

// ParseRetention parses "30d", "12h", "90m"; "0", "off" or "forever" keep
// everything (0).
func ParseRetention(v string) (time.Duration, error) {
	v = strings.TrimSpace(strings.ToLower(v))
	switch v {
	case "0", "off", "forever", "never":
		return 0, nil
	}
	if n, ok := strings.CutSuffix(v, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("%q: expected a duration such as 30d, 12h or off", v)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%q: expected a duration such as 30d, 12h or off", v)
	}
	if d < time.Hour {
		return 0, fmt.Errorf("%q: retention must be at least 1h", v)
	}
	return d, nil
}

// ParseAskTimeout parses a duration between 5s and 10m.
func ParseAskTimeout(v string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("%q: expected a duration such as 60s", v)
	}
	if d < 5*time.Second || d > 10*time.Minute {
		return 0, fmt.Errorf("%q: must be between 5s and 10m", v)
	}
	return d, nil
}

// FormatRetention is the inverse of ParseRetention, for logs and the UI.
func FormatRetention(d time.Duration) string {
	if d == 0 {
		return "forever"
	}
	if d%(24*time.Hour) == 0 {
		return strconv.Itoa(int(d/(24*time.Hour))) + "d"
	}
	if d%time.Hour == 0 {
		return strconv.Itoa(int(d/time.Hour)) + "h"
	}
	return d.String()
}
