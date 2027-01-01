// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package telegram

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

// DecidedBy is recorded as who answered a request from Telegram.
const DecidedBy = "telegram"

// Button actions.
const (
	actAllow = "a"
	actHour  = "h"
	actDeny  = "d"
)

const (
	pollWait     = 25 * time.Second
	argsMax      = 800 // runes of the redacted arguments in a message
	callTimeout  = 15 * time.Second
	defaultCheck = 2 * time.Second
)

// Bot runs in `monitor serve`. It sends pending requests to the paired
// chat and records the answers. It reads telegram.json every few seconds,
// so `monitor telegram setup` and `off` take effect without a restart.
type Bot struct {
	St   *sqlite.Store
	Path string // telegram.json
	API  string // "" means DefaultAPI
	Logf func(string, ...any)
	Now  func() time.Time
	// Check is how often the configuration is read again.
	Check time.Duration

	events chan event
	once   sync.Once
}

type event struct {
	id      string
	a       *sqlite.Approval // set for a new pending request
	settled bool
}

func (b *Bot) init() {
	b.once.Do(func() { b.events = make(chan event, 256) })
}

// Pending implements approval.Watcher.
func (b *Bot) Pending(a sqlite.Approval) {
	b.init()
	select {
	case b.events <- event{id: a.ID, a: &a}:
	default:
		b.logf("telegram: too many requests at once; %s is only in the web UI", a.ID)
	}
}

// Settled implements approval.Watcher.
func (b *Bot) Settled(id string) {
	b.init()
	select {
	case b.events <- event{id: id, settled: true}:
	default:
	}
}

func (b *Bot) logf(f string, a ...any) {
	if b.Logf != nil {
		b.Logf(f, a...)
	}
}

func (b *Bot) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// Run works until ctx is done.
func (b *Bot) Run(ctx context.Context) {
	b.init()
	every := b.Check
	if every <= 0 {
		every = defaultCheck
	}
	tick := time.NewTicker(every)
	defer tick.Stop()

	var (
		cur     *session
		stop    context.CancelFunc
		lastErr string
	)
	end := func() {
		if stop != nil {
			stop()
			cur.wg.Wait()
		}
		cur, stop = nil, nil
	}
	defer end()
	reload := func() {
		c, err := Load(b.Path)
		if err != nil {
			if msg := err.Error(); msg != lastErr {
				b.logf("telegram: %v; approvals from the phone are off", err)
				lastErr = msg
			}
			end()
			return
		}
		lastErr = ""
		if c == nil {
			if cur != nil {
				b.logf("telegram: disconnected")
			}
			end()
			return
		}
		if cur != nil && cur.cfg.same(c) {
			return
		}
		end()
		sctx, cancel := context.WithCancel(ctx)
		cur, stop = b.start(sctx, c), cancel
	}
	reload()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			reload()
		case ev := <-b.events:
			if cur == nil {
				continue
			}
			if ev.settled {
				cur.finish(ctx, ev.id)
			} else {
				cur.announce(ctx, *ev.a)
			}
		}
	}
}

// session is one paired configuration at work.
type session struct {
	b   *Bot
	cfg *Config
	cl  *Client
	wg  sync.WaitGroup
	// began is when the session started: older messages (such as the
	// pairing code) get no answer.
	began time.Time

	mu   sync.Mutex
	msgs map[string]sent // approval id -> its message
}

type sent struct {
	msg  int64
	head string // the message text without arguments and buttons
}

func (b *Bot) start(ctx context.Context, c *Config) *session {
	s := &session{b: b, cfg: c, cl: &Client{Token: c.Token, API: b.API}, msgs: map[string]sent{}, began: b.now()}
	b.logf("telegram: approvals go to @%s", c.Bot)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.poll(ctx)
	}()
	// Requests that were already waiting when the bot started.
	if list, err := b.St.Approvals(ctx, 0); err == nil {
		for _, a := range list {
			if a.State == sqlite.ApprovalPending && a.Expires.After(b.now()) {
				s.announce(ctx, a)
			}
		}
	}
	return s
}

// announce sends a pending request with its buttons.
func (s *session) announce(ctx context.Context, a sqlite.Approval) {
	s.mu.Lock()
	_, done := s.msgs[a.ID]
	s.mu.Unlock()
	if done || !a.Expires.After(s.b.now()) {
		return
	}
	head := headText(a)
	text := pendingText(a, head, !s.cfg.HideArgs, s.cfg.AllowProtected, s.b.now())
	rows := [][]Button{buttons(s.cfg.Secret, a, s.cfg.AllowProtected)}
	c, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	id, err := s.send(c, text, rows)
	if err != nil {
		s.b.logf("telegram: cannot send request %s: %v", a.ID, err)
		return
	}
	s.mu.Lock()
	s.msgs[a.ID] = sent{msg: id, head: head}
	s.mu.Unlock()
}

// send retries once after a rate limit.
func (s *session) send(ctx context.Context, text string, rows [][]Button) (int64, error) {
	id, err := s.cl.Send(ctx, s.cfg.ChatID, text, rows)
	var ae *APIError
	if errors.As(err, &ae) && ae.Code == 429 && ae.RetryAfter > 0 && ae.RetryAfter <= 10 {
		select {
		case <-ctx.Done():
			return 0, err
		case <-time.After(time.Duration(ae.RetryAfter) * time.Second):
		}
		id, err = s.cl.Send(ctx, s.cfg.ChatID, text, rows)
	}
	return id, err
}

// finish replaces a request's message with how it ended.
func (s *session) finish(ctx context.Context, id string) {
	s.mu.Lock()
	m, ok := s.msgs[id]
	delete(s.msgs, id)
	s.mu.Unlock()
	if !ok {
		return
	}
	c, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	a, err := s.b.St.Approval(c, id)
	if err != nil || a == nil {
		return
	}
	if err := s.cl.Edit(c, s.cfg.ChatID, m.msg, m.head+"\n\n"+outcomeText(*a)); err != nil {
		s.b.logf("telegram: cannot update the message of %s: %v", id, err)
	}
}

func (s *session) poll(ctx context.Context) {
	var offset int64
	var lastErr string
	for ctx.Err() == nil {
		ups, err := s.cl.GetUpdates(ctx, offset, pollWait)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			wait := 5 * time.Second
			var ae *APIError
			if errors.As(err, &ae) && ae.Code == 401 {
				wait = time.Minute
				err = errors.New("the bot token was refused (revoked in @BotFather?): run monitor telegram off, then setup")
			} else if errors.As(err, &ae) && ae.Code == 409 {
				err = errors.New("another program reads this bot's updates (a second monitor, or a webhook)")
			}
			if msg := err.Error(); msg != lastErr {
				s.b.logf("telegram: %v", err)
				lastErr = msg
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			continue
		}
		lastErr = ""
		for _, u := range ups {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			switch {
			case u.CallbackQuery != nil:
				s.press(ctx, *u.CallbackQuery)
			case u.Message != nil:
				s.message(ctx, *u.Message)
			}
		}
	}
}

func (s *session) paired(user int64, chat int64) bool {
	return user == s.cfg.UserID && chat == s.cfg.ChatID
}

// message answers the paired user's own messages; others get no answer.
func (s *session) message(ctx context.Context, m Message) {
	if m.From == nil || !s.paired(m.From.ID, m.Chat.ID) {
		return
	}
	if m.Date != 0 && time.Unix(m.Date, 0).Before(s.began.Add(-5*time.Second)) {
		return
	}
	c, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	if strings.HasPrefix(strings.TrimSpace(m.Text), "/pending") {
		list, err := s.b.St.Approvals(c, 0)
		n := 0
		if err == nil {
			for _, a := range list {
				if a.State == sqlite.ApprovalPending && a.Expires.After(s.b.now()) {
					s.mu.Lock()
					delete(s.msgs, a.ID) // send it again, at the bottom of the chat
					s.mu.Unlock()
					s.announce(ctx, a)
					n++
				}
			}
		}
		if n > 0 {
			return
		}
		_, _ = s.cl.Send(c, s.cfg.ChatID, "No calls are waiting for approval.", nil)
		return
	}
	_, _ = s.cl.Send(c, s.cfg.ChatID, "Calls that wait for your approval appear here, with buttons to allow or deny them. /pending sends the waiting ones again.", nil)
}

// press records the answer a button gives.
func (s *session) press(ctx context.Context, q CallbackQuery) {
	c, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	if q.Message == nil || !s.paired(q.From.ID, q.Message.Chat.ID) {
		s.b.logf("telegram: ignored a button from user %d, who is not the paired user", q.From.ID)
		_ = s.cl.Answer(c, q.ID, "Not allowed.")
		return
	}
	act, id, ok := verify(s.cfg.Secret, q.Data)
	if !ok {
		s.b.logf("telegram: ignored a button with a bad signature")
		_ = s.cl.Answer(c, q.ID, "This button is not valid.")
		return
	}
	notice, err := s.decide(c, act, id)
	if err != nil {
		s.b.logf("telegram: request %s: %v", id, err)
		notice = err.Error()
	}
	_ = s.cl.Answer(c, q.ID, notice)
	// Update the message now rather than at the next scan.
	s.mu.Lock()
	_, known := s.msgs[id]
	if !known {
		// A message from before a restart: edit it in place.
		if a, _ := s.b.St.Approval(c, id); a != nil && a.State != sqlite.ApprovalPending {
			s.msgs[id] = sent{msg: q.Message.MessageID, head: headText(*a)}
			known = true
		}
	}
	s.mu.Unlock()
	if known {
		s.finish(ctx, id)
	}
}

// decide settles a request as the button says; the notice is shown on the
// phone.
func (s *session) decide(ctx context.Context, act, id string) (string, error) {
	a, err := s.b.St.Approval(ctx, id)
	if err != nil {
		return "", err
	}
	if a == nil {
		return "", errors.New("this request is no longer known")
	}
	if a.State != sqlite.ApprovalPending {
		return "Already " + a.State + ".", nil
	}
	now := s.b.now()
	if !a.Expires.After(now) {
		return "Too late: the call was denied when the time ran out.", nil
	}
	state := sqlite.ApprovalApproved
	var grant *sqlite.Grant
	switch act {
	case actDeny:
		state = sqlite.ApprovalDenied
	case actAllow, actHour:
		if a.Rule == policy.ProtectRule && !s.cfg.AllowProtected {
			return "", errors.New("this call would change the monitor itself: approve it on the computer")
		}
		if act == actHour {
			grant, err = approval.NewGrant(approval.GrantFor{Kind: a.Kind, Server: a.Server, Tool: a.Tool, Resource: a.Resource,
				Provider: a.Provider, Model: a.Model, Rule: a.Rule, SessionID: a.SessionID},
				approval.Scope{For: time.Hour}, DecidedBy, DecidedBy, now)
			if err != nil {
				return "", err
			}
		}
	default:
		return "", errors.New("unknown button")
	}
	ok, err := s.b.St.SettleApprovalBy(ctx, id, state, DecidedBy, now)
	if err != nil {
		return "", err
	}
	if !ok {
		cur, _ := s.b.St.ApprovalState(ctx, id)
		return "Already " + cur + ".", nil
	}
	s.b.logf("approval %s: %s from Telegram", id, state)
	if grant != nil {
		if err := s.b.St.CreateGrant(ctx, grant); err != nil {
			return "", fmt.Errorf("allowed, but remembering it for 1h failed: %v", err)
		}
		s.b.logf("telegram: remembered as grant %s for 1h", grant.ID)
		return "Allowed, and for 1h.", nil
	}
	if state == sqlite.ApprovalDenied {
		return "Denied.", nil
	}
	return "Allowed.", nil
}

// ---- buttons ----

func sign(secret, act, id string) string {
	key, _ := hex.DecodeString(secret)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(act + ":" + id))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))[:22]
}

func data(secret, act, id string) string { return act + ":" + id + ":" + sign(secret, act, id) }

// verify checks a button's data and returns its action and request id.
func verify(secret, d string) (act, id string, ok bool) {
	parts := strings.Split(d, ":")
	if len(parts) != 3 {
		return "", "", false
	}
	act, id = parts[0], parts[1]
	switch act {
	case actAllow, actHour, actDeny:
	default:
		return "", "", false
	}
	if id == "" || !hmac.Equal([]byte(parts[2]), []byte(sign(secret, act, id))) {
		return "", "", false
	}
	return act, id, true
}

// buttons are the answers a request can get from the phone. A call that
// would change the monitor itself can only be denied there, unless the
// developer allowed approving those from the phone; even then it is never
// remembered (no "Allow 1h"), as in the web UI.
func buttons(secret string, a sqlite.Approval, allowProtected bool) []Button {
	deny := Button{Text: "Deny", Data: data(secret, actDeny, a.ID)}
	if a.Rule == policy.ProtectRule {
		if !allowProtected {
			return []Button{deny}
		}
		return []Button{{Text: "Allow once", Data: data(secret, actAllow, a.ID)}, deny}
	}
	row := []Button{{Text: "Allow", Data: data(secret, actAllow, a.ID)}}
	if a.Rule != "" {
		row = append(row, Button{Text: "Allow 1h", Data: data(secret, actHour, a.ID)})
	}
	return append(row, deny)
}

// ---- texts ----

func headText(a sqlite.Approval) string {
	head := approval.Describe(a)
	if a.Rule != "" {
		head += "\nRule: " + a.Rule
	}
	return head
}

func pendingText(a sqlite.Approval, head string, args, allowProtected bool, now time.Time) string {
	var b strings.Builder
	b.WriteString("Approval needed\n")
	b.WriteString(head)
	if args && a.Detail != "" {
		b.WriteString("\nWhy: " + a.Detail)
	}
	if args && a.ArgsPreview != "" {
		b.WriteString("\n\nArguments (redacted):\n")
		b.WriteString(clip(argsText(a.ArgsPreview), argsMax))
	}
	fmt.Fprintf(&b, "\n\nWaits until %s (%s). No answer means deny.", a.Expires.Local().Format("15:04:05"), waitText(a.Expires.Sub(now)))
	if a.Rule == policy.ProtectRule {
		if allowProtected {
			b.WriteString("\nWarning: this call would change the monitor itself (its policy, settings, hooks or service). Allow it only if you expect it.")
		} else {
			b.WriteString("\nThis call would change the monitor itself: it can be approved only on the computer.")
		}
	}
	return b.String()
}

// argsFirst are the arguments shown first: what the call is for, then what
// it does.
var argsFirst = []string{"description", "command", "file_path", "notebook_path", "path", "url", "query"}

// argsText shows the arguments as text to read on a phone: one argument per
// line, text values as they are (a command with its line breaks, no JSON
// escapes), other values as compact JSON. Arguments that are not a JSON
// object (or were cut short when stored) are shown as they are.
func argsText(preview string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(preview), &m); err != nil || len(m) == 0 {
		return preview
	}
	keys := make([]string, 0, len(m))
	for _, k := range argsFirst {
		if _, ok := m[k]; ok {
			keys = append(keys, k)
		}
	}
	rest := make([]string, 0, len(m))
	for k := range m {
		if !slices.Contains(argsFirst, k) {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	keys = append(keys, rest...)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteString("\n")
		}
		switch v := m[k].(type) {
		case string:
			if strings.Contains(v, "\n") || len(v) > 60 {
				b.WriteString(k + ":\n" + v)
			} else {
				b.WriteString(k + ": " + v)
			}
		default:
			j, _ := json.Marshal(v)
			b.WriteString(k + ": " + string(j))
		}
	}
	return b.String()
}

// waitText is a wait as people say it: "10 min", "45 s".
func waitText(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Round(time.Second)/time.Second))
	}
	return fmt.Sprintf("%d min", int(d.Round(time.Minute)/time.Minute))
}

func outcomeText(a sqlite.Approval) string {
	by := ""
	if a.DecidedBy != "" {
		by = " (" + a.DecidedBy + ")"
	}
	switch a.State {
	case sqlite.ApprovalApproved:
		return "Allowed" + by
	case sqlite.ApprovalDenied:
		return "Denied" + by
	case sqlite.ApprovalExpired:
		return "Expired: nobody answered in time, so the call was denied"
	case sqlite.ApprovalCanceled:
		return "Canceled: the agent stopped waiting"
	}
	return a.State
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}
