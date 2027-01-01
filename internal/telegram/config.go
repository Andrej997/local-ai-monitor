// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

// Package telegram answers calls that wait for approval from a phone: a
// Telegram bot the developer made sends each pending request to their own
// chat with Allow / Allow 1h / Deny buttons, and `monitor serve` records
// the answer like one given in the web UI.
//
// Nothing listens for Telegram: serve polls the Bot API (getUpdates), so
// the monitor stays reachable only on 127.0.0.1. A button counts only when
// it comes from the paired user in the paired chat and carries a signature
// made with a secret that never leaves this machine.
package telegram

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/config"
)

// Config is the paired bot and chat, kept in telegram.json (mode 0600).
type Config struct {
	Token  string    `json:"token"`   // from @BotFather
	Bot    string    `json:"bot"`     // the bot's username, for messages
	ChatID int64     `json:"chat_id"` // the developer's private chat with the bot
	UserID int64     `json:"user_id"` // the developer's Telegram user
	Secret string    `json:"secret"`  // hex; signs the buttons
	Paired time.Time `json:"paired"`
	// HideArgs leaves the call's (redacted) arguments out of the messages,
	// which then pass through Telegram's servers with less detail.
	HideArgs bool `json:"hide_args,omitempty"`
	// AllowProtected lets calls under the self-protection be approved from
	// the phone too, once each, as in the web UI. Off, they can only be
	// denied there.
	AllowProtected bool `json:"allow_self_protection,omitempty"`
}

// Path is where the configuration is kept.
func Path() string {
	if p := os.Getenv("MONITOR_TELEGRAM"); p != "" {
		return p
	}
	return filepath.Join(config.Home(), "telegram.json")
}

// Load reads the configuration; no file means (nil, nil). A file that
// others can read is refused: the token approves calls.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if runtime.GOOS != "windows" {
		if fi, err := f.Stat(); err == nil && fi.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s can be read by other users (mode %v): run chmod 600 on it", path, fi.Mode().Perm())
		}
	}
	var c Config
	if err := json.NewDecoder(f).Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.valid(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) valid() error {
	switch {
	case c.Token == "":
		return errors.New("no bot token")
	case c.ChatID == 0 || c.UserID == 0:
		return errors.New("no paired chat: run monitor telegram setup")
	case len(c.Secret) < 32:
		return errors.New("no signing secret: run monitor telegram off, then setup again")
	}
	if _, err := hex.DecodeString(c.Secret); err != nil {
		return errors.New("the signing secret is not hex")
	}
	return nil
}

// same reports whether two configurations work the same way.
func (c *Config) same(o *Config) bool {
	return c.Token == o.Token && c.Bot == o.Bot && c.ChatID == o.ChatID && c.UserID == o.UserID &&
		c.Secret == o.Secret && c.HideArgs == o.HideArgs && c.AllowProtected == o.AllowProtected
}

// Save writes the configuration atomically with mode 0600.
func Save(path string, c *Config) error {
	if err := c.valid(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".telegram-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// NewSecret returns a fresh signing secret.
func NewSecret() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
