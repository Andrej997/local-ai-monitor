// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// DefaultAPI is the Telegram Bot API.
const DefaultAPI = "https://api.telegram.org"

// Client calls the few Bot API methods the monitor needs. Its errors never
// contain the token, which is part of every request URL.
type Client struct {
	Token string
	API   string // "" means DefaultAPI
	HTTP  *http.Client
}

// APIError is an error the Bot API answered with.
type APIError struct {
	Code        int
	Description string
	RetryAfter  int // seconds, for 429
}

func (e *APIError) Error() string {
	return fmt.Sprintf("telegram: %d %s", e.Code, e.Description)
}

// Types, as far as the monitor reads them.
type (
	User struct {
		ID       int64  `json:"id"`
		IsBot    bool   `json:"is_bot"`
		Username string `json:"username"`
	}
	Chat struct {
		ID   int64  `json:"id"`
		Type string `json:"type"`
	}
	Message struct {
		MessageID int64  `json:"message_id"`
		From      *User  `json:"from"`
		Chat      Chat   `json:"chat"`
		Date      int64  `json:"date"` // Unix seconds
		Text      string `json:"text"`
	}
	CallbackQuery struct {
		ID      string   `json:"id"`
		From    User     `json:"from"`
		Message *Message `json:"message"`
		Data    string   `json:"data"`
	}
	Update struct {
		UpdateID      int64          `json:"update_id"`
		Message       *Message       `json:"message"`
		CallbackQuery *CallbackQuery `json:"callback_query"`
	}
	Button struct {
		Text string `json:"text"`
		Data string `json:"callback_data"`
	}
	keyboard struct {
		Rows [][]Button `json:"inline_keyboard"`
	}
)

func (c *Client) call(ctx context.Context, method string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	base := c.API
	if base == "" {
		base = DefaultAPI
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/bot"+c.Token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return c.scrub(err)
	}
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return c.scrub(err)
	}
	defer resp.Body.Close()
	var r struct {
		OK          bool            `json:"ok"`
		Result      json.RawMessage `json:"result"`
		ErrorCode   int             `json:"error_code"`
		Description string          `json:"description"`
		Parameters  struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r); err != nil {
		return fmt.Errorf("telegram %s: HTTP %d, unreadable answer", method, resp.StatusCode)
	}
	if !r.OK {
		code := r.ErrorCode
		if code == 0 {
			code = resp.StatusCode
		}
		return &APIError{Code: code, Description: c.scrubText(r.Description), RetryAfter: r.Parameters.RetryAfter}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(r.Result, out)
}

func (c *Client) scrubText(s string) string {
	if c.Token == "" {
		return s
	}
	return strings.ReplaceAll(s, c.Token, "<token>")
}

func (c *Client) scrub(err error) error {
	if c.Token == "" || !strings.Contains(err.Error(), c.Token) {
		return err
	}
	return errors.New(c.scrubText(err.Error()))
}

// GetMe returns the bot itself; it checks the token.
func (c *Client) GetMe(ctx context.Context) (User, error) {
	var u User
	err := c.call(ctx, "getMe", struct{}{}, &u)
	return u, err
}

// GetUpdates waits up to wait for updates after offset.
func (c *Client) GetUpdates(ctx context.Context, offset int64, wait time.Duration) ([]Update, error) {
	var us []Update
	err := c.call(ctx, "getUpdates", map[string]any{
		"offset": offset, "timeout": int(wait.Seconds()),
		"allowed_updates": []string{"message", "callback_query"},
	}, &us)
	return us, err
}

// Send sends plain text (never parsed as Markdown or HTML: it carries text
// an agent wrote) with optional button rows, and returns the message id.
func (c *Client) Send(ctx context.Context, chat int64, text string, rows [][]Button) (int64, error) {
	in := map[string]any{"chat_id": chat, "text": text, "link_preview_options": map[string]bool{"is_disabled": true}}
	if len(rows) > 0 {
		in["reply_markup"] = keyboard{Rows: rows}
	}
	var m Message
	err := c.call(ctx, "sendMessage", in, &m)
	return m.MessageID, err
}

// Edit replaces a message's text and removes its buttons.
func (c *Client) Edit(ctx context.Context, chat, msg int64, text string) error {
	err := c.call(ctx, "editMessageText", map[string]any{
		"chat_id": chat, "message_id": msg, "text": text,
		"link_preview_options": map[string]bool{"is_disabled": true},
		"reply_markup":         keyboard{Rows: [][]Button{}},
	}, nil)
	var ae *APIError
	if errors.As(err, &ae) && strings.Contains(ae.Description, "not modified") {
		return nil
	}
	return err
}

// Answer ends the spinner on a pressed button, with a short notice.
func (c *Client) Answer(ctx context.Context, id, text string) error {
	return c.call(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": id, "text": text}, nil)
}
