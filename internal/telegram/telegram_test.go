// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package telegram

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
)

const (
	token = "123456:secret-token"
	chat  = int64(42)
	user  = int64(7)
)

// fakeAPI is a Bot API that records calls and hands out queued updates.
type fakeAPI struct {
	mu      sync.Mutex
	calls   []call
	updates []Update
	next    int64
	msgID   int64
}

type call struct {
	method string
	body   map[string]any
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	prefix := "/bot" + token + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error_code":401,"description":"Unauthorized"}`))
		return
	}
	method := strings.TrimPrefix(r.URL.Path, prefix)
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	reply := func(v any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": v})
	}
	if method == "getUpdates" {
		off := int64(body["offset"].(float64))
		for i := 0; i < 20; i++ {
			f.mu.Lock()
			var out []Update
			for _, u := range f.updates {
				if u.UpdateID >= off {
					out = append(out, u)
				}
			}
			f.mu.Unlock()
			if len(out) > 0 {
				reply(out)
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
		reply([]Update{})
		return
	}
	f.mu.Lock()
	f.calls = append(f.calls, call{method, body})
	f.msgID++
	id := f.msgID
	f.mu.Unlock()
	switch method {
	case "sendMessage":
		reply(Message{MessageID: id, Chat: Chat{ID: chat}})
	default:
		reply(true)
	}
}

func (f *fakeAPI) push(u Update) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	u.UpdateID = f.next
	f.updates = append(f.updates, u)
}

func (f *fakeAPI) find(method string) []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []call
	for _, c := range f.calls {
		if c.method == method {
			out = append(out, c)
		}
	}
	return out
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// buttonsOf returns the callback data of a sent message's buttons by label.
func buttonsOf(c call) map[string]string {
	out := map[string]string{}
	rm, _ := c.body["reply_markup"].(map[string]any)
	rows, _ := rm["inline_keyboard"].([]any)
	for _, row := range rows {
		for _, b := range row.([]any) {
			m := b.(map[string]any)
			out[m["text"].(string)] = m["callback_data"].(string)
		}
	}
	return out
}

type rig struct {
	api *fakeAPI
	st  *sqlite.Store
	bot *Bot
}

func setup(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	st, err := sqlite.Open(filepath.Join(dir, "monitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	api := &fakeAPI{}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	path := filepath.Join(dir, "telegram.json")
	if err := Save(path, &Config{Token: token, Bot: "dev_bot", ChatID: chat, UserID: user, Secret: NewSecret()}); err != nil {
		t.Fatal(err)
	}
	bot := &Bot{St: st, Path: path, API: srv.URL, Check: 20 * time.Millisecond, Logf: t.Logf}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { bot.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return &rig{api: api, st: st, bot: bot}
}

func (r *rig) request(t *testing.T, rule, args string) sqlite.Approval {
	t.Helper()
	now := time.Now()
	a := sqlite.Approval{ID: NewSecret()[:24], Created: now, Expires: now.Add(time.Minute), Kind: "tool",
		Server: "claude-code", Tool: "Bash", Rule: rule, ClientName: "claude-code", SessionID: "s1", ArgsPreview: args}
	if err := r.st.CreateApproval(context.Background(), &a); err != nil {
		t.Fatal(err)
	}
	a.State = sqlite.ApprovalPending
	return a
}

// sent waits until the n-th message is sent and returns it.
func (r *rig) sent(t *testing.T, n int) call {
	t.Helper()
	waitFor(t, "a message", func() bool { return len(r.api.find("sendMessage")) >= n })
	return r.api.find("sendMessage")[n-1]
}

func (r *rig) press(from, inChat int64, msg int64, d string) {
	r.api.push(Update{CallbackQuery: &CallbackQuery{ID: "q", From: User{ID: from},
		Message: &Message{MessageID: msg, Chat: Chat{ID: inChat}}, Data: d}})
}

func (r *rig) state(t *testing.T, id string) *sqlite.Approval {
	t.Helper()
	a, err := r.st.Approval(context.Background(), id)
	if err != nil || a == nil {
		t.Fatalf("approval %s: %v", id, err)
	}
	return a
}

func TestApproveFromPhone(t *testing.T) {
	r := setup(t)
	a := r.request(t, "learned-hosts", `{"command":"git push origin main"}`)
	time.Sleep(50 * time.Millisecond) // let the session start
	r.bot.Pending(a)
	m := r.sent(t, 1)
	text := m.body["text"].(string)
	for _, want := range []string{"Approval needed", "claude-code › Bash", "Rule: learned-hosts", "git push origin main", "No answer means deny"} {
		if !strings.Contains(text, want) {
			t.Errorf("message lacks %q:\n%s", want, text)
		}
	}
	if _, ok := m.body["parse_mode"]; ok {
		t.Error("messages must be plain text")
	}
	b := buttonsOf(m)
	if b["Allow"] == "" || b["Allow 1h"] == "" || b["Deny"] == "" {
		t.Fatalf("buttons: %v", b)
	}

	// Someone else, and a forged button, change nothing.
	r.press(99, chat, 1, b["Allow"])
	r.press(user, chat, 1, "a:"+a.ID+":AAAAAAAAAAAAAAAAAAAAAA")
	r.press(user, chat, 1, strings.Replace(b["Deny"], "d:", "a:", 1)) // deny's signature on allow
	waitFor(t, "three answers", func() bool { return len(r.api.find("answerCallbackQuery")) >= 3 })
	if st := r.state(t, a.ID).State; st != sqlite.ApprovalPending {
		t.Fatalf("state after bad buttons: %s", st)
	}

	r.press(user, chat, 1, b["Allow"])
	waitFor(t, "approval", func() bool { return r.state(t, a.ID).State == sqlite.ApprovalApproved })
	if by := r.state(t, a.ID).DecidedBy; by != DecidedBy {
		t.Errorf("decided by %q", by)
	}
	waitFor(t, "the message to be updated", func() bool { return len(r.api.find("editMessageText")) >= 1 })
	e := r.api.find("editMessageText")[0]
	if got := e.body["text"].(string); !strings.Contains(got, "Allowed (telegram)") || strings.Contains(got, "git push") {
		t.Errorf("edited text: %q", got)
	}

	// A second press on the same request does nothing more.
	r.press(user, chat, 1, b["Deny"])
	waitFor(t, "an answer", func() bool { return len(r.api.find("answerCallbackQuery")) >= 5 })
	if st := r.state(t, a.ID).State; st != sqlite.ApprovalApproved {
		t.Fatalf("state changed to %s", st)
	}
	last := r.api.find("answerCallbackQuery")[4]
	if !strings.Contains(last.body["text"].(string), "Already approved") {
		t.Errorf("answer: %v", last.body["text"])
	}
}

func TestAllowForAnHour(t *testing.T) {
	r := setup(t)
	time.Sleep(50 * time.Millisecond)
	a := r.request(t, "learned-hosts", "")
	r.bot.Pending(a)
	b := buttonsOf(r.sent(t, 1))
	r.press(user, chat, 1, b["Allow 1h"])
	waitFor(t, "approval", func() bool { return r.state(t, a.ID).State == sqlite.ApprovalApproved })
	gs, err := r.st.Grants(context.Background(), time.Now())
	if err != nil || len(gs) != 1 {
		t.Fatalf("grants: %v %v", gs, err)
	}
	g := gs[0]
	if g.Source != DecidedBy || g.Rule != "learned-hosts" || g.Tool != "Bash" || g.SessionID != "" {
		t.Errorf("grant: %+v", g)
	}
	if d := g.Expires.Sub(g.Created); d != time.Hour {
		t.Errorf("grant lasts %s", d)
	}
}

func TestDenyAndProtection(t *testing.T) {
	r := setup(t)
	time.Sleep(50 * time.Millisecond)
	a := r.request(t, policy.ProtectRule, `{"command":"rm ~/.monitor/policy.yaml"}`)
	r.bot.Pending(a)
	m := r.sent(t, 1)
	b := buttonsOf(m)
	if len(b) != 1 || b["Deny"] == "" {
		t.Fatalf("self-protection buttons: %v", b)
	}
	if !strings.Contains(m.body["text"].(string), "only on the computer") {
		t.Errorf("text: %s", m.body["text"])
	}
	// Even a correctly signed allow is refused for self-protection.
	r.press(user, chat, 1, data(r.bot.cfgSecret(t), actAllow, a.ID))
	waitFor(t, "an answer", func() bool { return len(r.api.find("answerCallbackQuery")) >= 1 })
	if st := r.state(t, a.ID).State; st != sqlite.ApprovalPending {
		t.Fatalf("self-protection approved from the phone: %s", st)
	}
	r.press(user, chat, 1, b["Deny"])
	waitFor(t, "denial", func() bool { return r.state(t, a.ID).State == sqlite.ApprovalDenied })
}

func TestSettledElsewhere(t *testing.T) {
	r := setup(t)
	time.Sleep(50 * time.Millisecond)
	a := r.request(t, "r", "")
	r.bot.Pending(a)
	r.sent(t, 1)
	if _, err := r.st.SettleApprovalBy(context.Background(), a.ID, sqlite.ApprovalDenied, "terminal", time.Now()); err != nil {
		t.Fatal(err)
	}
	r.bot.Settled(a.ID)
	waitFor(t, "the message to be updated", func() bool { return len(r.api.find("editMessageText")) >= 1 })
	if got := r.api.find("editMessageText")[0].body["text"].(string); !strings.Contains(got, "Denied (terminal)") {
		t.Errorf("edited text: %q", got)
	}
}

func TestHideArgsAndPending(t *testing.T) {
	r := setup(t)
	c, _ := Load(r.bot.Path)
	c.HideArgs = true
	if err := Save(r.bot.Path, c); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the bot reads the new configuration
	a := r.request(t, "r", `{"command":"cat notes.txt"}`)
	r.bot.Pending(a)
	if text := r.sent(t, 1).body["text"].(string); strings.Contains(text, "notes.txt") {
		t.Errorf("arguments shown with hide_args: %s", text)
	}
	// /pending sends the waiting request again; others, and messages from
	// before the bot started, get no answer.
	r.api.push(Update{Message: &Message{From: &User{ID: user}, Chat: Chat{ID: chat}, Text: "/pending", Date: time.Now().Add(-time.Hour).Unix()}})
	r.api.push(Update{Message: &Message{From: &User{ID: 99}, Chat: Chat{ID: 99}, Text: "/pending"}})
	r.api.push(Update{Message: &Message{From: &User{ID: user}, Chat: Chat{ID: chat}, Text: "/pending"}})
	m := r.sent(t, 2)
	if int64(m.body["chat_id"].(float64)) != chat || !strings.Contains(m.body["text"].(string), "Approval needed") {
		t.Errorf("second message: %v", m.body)
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(r.api.find("sendMessage")); n != 2 {
		t.Errorf("%d messages, want 2", n)
	}
}

func TestVerify(t *testing.T) {
	s := NewSecret()
	d := data(s, actDeny, "abc")
	if len(d) > 64 {
		t.Errorf("callback data is %d bytes; Telegram allows 64", len(d))
	}
	if act, id, ok := verify(s, d); !ok || act != actDeny || id != "abc" {
		t.Errorf("verify(%q) = %q %q %v", d, act, id, ok)
	}
	for _, bad := range []string{"", "d:abc", strings.Replace(d, "abc", "abd", 1), "x" + d[1:], d + ":x"} {
		if _, _, ok := verify(s, bad); ok {
			t.Errorf("verify(%q) accepted", bad)
		}
	}
	if _, _, ok := verify(NewSecret(), d); ok {
		t.Error("another secret accepted")
	}
	if l := len(data(s, actHour, NewSecret()[:24])); l > 64 {
		t.Errorf("callback data for a real id is %d bytes", l)
	}
}

func TestConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "telegram.json")
	if c, err := Load(path); c != nil || err != nil {
		t.Fatalf("missing file: %v %v", c, err)
	}
	c := &Config{Token: token, Bot: "b", ChatID: chat, UserID: user, Secret: NewSecret()}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode().Perm())
		}
		_ = os.Chmod(path, 0o644)
		if _, err := Load(path); err == nil {
			t.Error("a file others can read was accepted")
		}
		_ = os.Chmod(path, 0o600)
	}
	got, err := Load(path)
	if err != nil || !got.same(c) {
		t.Fatalf("Load: %+v %v", got, err)
	}
	if err := Save(path, &Config{Token: token}); err == nil {
		t.Error("saved a configuration without a chat")
	}
}

func TestErrorsHideToken(t *testing.T) {
	cl := &Client{Token: token, API: "http://127.0.0.1:1"}
	_, err := cl.GetMe(context.Background())
	if err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Errorf("error: %v", err)
	}
	srv := httptest.NewServer(&fakeAPI{})
	defer srv.Close()
	_, err = (&Client{Token: "1:wrong", API: srv.URL}).GetMe(context.Background())
	if ae, ok := err.(*APIError); !ok || ae.Code != 401 {
		t.Errorf("wrong token: %v", err)
	}
}

// cfgSecret reads the signing secret the bot uses.
func (b *Bot) cfgSecret(t *testing.T) string {
	t.Helper()
	c, err := Load(b.Path)
	if err != nil || c == nil {
		t.Fatal(err)
	}
	return c.Secret
}

func TestArgsText(t *testing.T) {
	got := argsText(`{"command":"cd \"/tmp/x\"; make\nmake test","description":"Build and test","timeout":120000}`)
	want := "description: Build and test\ncommand:\ncd \"/tmp/x\"; make\nmake test\ntimeout: 120000"
	if got != want {
		t.Errorf("Bash:\n got %q\nwant %q", got, want)
	}
	if got := argsText(`{"file_path":"/a/b.go","old_string":"x","new_string":"y"}`); got != "file_path: /a/b.go\nnew_string: y\nold_string: x" {
		t.Errorf("Edit: %q", got)
	}
	for _, raw := range []string{`{"command":"cut sh…[truncated`, `["a"]`, `plain text`, `{}`} {
		if got := argsText(raw); got != raw {
			t.Errorf("argsText(%q) = %q, want it unchanged", raw, got)
		}
	}
	if w := waitText(10*time.Minute - 300*time.Millisecond); w != "10 min" {
		t.Errorf("waitText: %q", w)
	}
	if w := waitText(45 * time.Second); w != "45 s" {
		t.Errorf("waitText: %q", w)
	}
}

func TestProtectionAllowedFromPhone(t *testing.T) {
	r := setup(t)
	c, _ := Load(r.bot.Path)
	c.AllowProtected = true
	if err := Save(r.bot.Path, c); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the bot reads the new configuration
	a := r.request(t, policy.ProtectRule, `{"command":"monitor hook uninstall"}`)
	r.bot.Pending(a)
	m := r.sent(t, 1)
	b := buttonsOf(m)
	if len(b) != 2 || b["Allow once"] == "" || b["Deny"] == "" {
		t.Fatalf("buttons: %v", b)
	}
	if text := m.body["text"].(string); !strings.Contains(text, "Warning: this call would change the monitor itself") {
		t.Errorf("text: %s", text)
	}
	// Remembering it is refused even with a correctly signed button.
	r.press(user, chat, 1, data(c.Secret, actHour, a.ID))
	waitFor(t, "an answer", func() bool { return len(r.api.find("answerCallbackQuery")) >= 1 })
	if st := r.state(t, a.ID).State; st != sqlite.ApprovalPending {
		t.Fatalf("a self-protection call was remembered: %s", st)
	}
	r.press(user, chat, 1, b["Allow once"])
	waitFor(t, "approval", func() bool { return r.state(t, a.ID).State == sqlite.ApprovalApproved })
	if gs, _ := r.st.Grants(context.Background(), time.Now()); len(gs) != 0 {
		t.Errorf("grants: %v", gs)
	}
}
