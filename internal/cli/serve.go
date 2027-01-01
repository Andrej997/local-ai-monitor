// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Andrej997/local-ai-monitor/internal/api"
	"github.com/Andrej997/local-ai-monitor/internal/approval"
	"github.com/Andrej997/local-ai-monitor/internal/bridge"
	"github.com/Andrej997/local-ai-monitor/internal/config"
	"github.com/Andrej997/local-ai-monitor/internal/content"
	"github.com/Andrej997/local-ai-monitor/internal/correlate"
	"github.com/Andrej997/local-ai-monitor/internal/destip"
	"github.com/Andrej997/local-ai-monitor/internal/event"
	"github.com/Andrej997/local-ai-monitor/internal/llm"
	"github.com/Andrej997/local-ai-monitor/internal/mcp"
	"github.com/Andrej997/local-ai-monitor/internal/otlp"
	"github.com/Andrej997/local-ai-monitor/internal/pipeline"
	"github.com/Andrej997/local-ai-monitor/internal/policy"
	"github.com/Andrej997/local-ai-monitor/internal/redact"
	"github.com/Andrej997/local-ai-monitor/internal/store/sqlite"
	"github.com/Andrej997/local-ai-monitor/internal/telegram"
	"github.com/Andrej997/local-ai-monitor/internal/upstream"
	"github.com/Andrej997/local-ai-monitor/internal/web"
	"github.com/Andrej997/local-ai-monitor/pkg/ext"
)

// DefaultAddr is where `monitor serve` listens.
const DefaultAddr = "127.0.0.1:8787"

func serversPath() string {
	if p := os.Getenv("MONITOR_SERVERS"); p != "" {
		return p
	}
	return filepath.Join(config.Home(), "servers.yaml")
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", DefaultAddr, "listen address (loopback only)")
	policyPath := fs.String("policy", config.PolicyPath(), "policy file")
	servers := fs.String("servers", serversPath(), "remote MCP servers file")
	open := fs.Bool("open", false, "open the web UI in the browser")
	anthropicUp := fs.String("anthropic-upstream", envOr("MONITOR_ANTHROPIC_UPSTREAM", llm.DefaultUpstreams["anthropic"]), "where /anthropic/ calls go")
	openaiUp := fs.String("openai-upstream", envOr("MONITOR_OPENAI_UPSTREAM", llm.DefaultUpstreams["openai"]), "where /openai/ calls go (any OpenAI-compatible API)")
	sf := addSettingsFlags(fs, true)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	settings, err := sf.resolve(fs)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if err := configureRedaction(settings); err != nil {
		fmt.Fprintln(os.Stderr, "redaction:", err)
		return 2
	}
	var otlpURL string
	if settings.OTLPEndpoint != "" {
		if otlpURL, err = otlp.URL(settings.OTLPEndpoint); err != nil {
			fmt.Fprintln(os.Stderr, "--otlp-endpoint:", err)
			return 2
		}
	}
	upstreams := map[string]*url.URL{}
	for name, raw := range map[string]string{"anthropic": *anthropicUp, "openai": *openaiUp} {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			fmt.Fprintf(os.Stderr, "--%s-upstream: %q is not an http(s) URL\n", name, raw)
			return 2
		}
		if pointsAt(u, *addr) {
			fmt.Fprintf(os.Stderr, "--%s-upstream points back at this proxy (%s)\n", name, raw)
			return 2
		}
		upstreams[name] = u
	}

	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "--addr:", err)
		return 2
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		fmt.Fprintf(os.Stderr, "refusing to listen on %s: only loopback addresses are allowed until the proxy has authentication\n", *addr)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	configureProtection(settings, *policyPath)
	watcher := policy.NewWatcher(*policyPath, logf)
	go watcher.Run(ctx, time.Second)
	registry := upstream.NewRegistry(*servers, logf)

	uiURL := "http://" + *addr + "/"
	toolCapture := content.New(settings.CaptureTools, settings.MaxContentBytes)
	promptCapture := content.New(settings.CapturePrompts, settings.MaxContentBytes)
	var sink event.Sink = event.Discard
	var writer *pipeline.AsyncWriter
	var approver approval.Approver
	hook := bridge.PolicyHook(exts.Policy, logf)
	logf("%s", versionLine())
	defer bridge.Close(exts.Audit)
	st, err := sqlite.Open(config.DBPath())
	var usage func(context.Context, time.Time) ([]policy.ModelTokens, error) // for tokens_today_over
	if err != nil {
		logf("cannot open the event store (%v); calls are still checked, but not recorded, and calls under an ask rule are denied", err)
		st = nil
		if len(exts.Audit) > 0 {
			writer = pipeline.NewAsyncWriter(&bridge.Inserter{Sinks: exts.Audit, Logf: logf}, 4096, logf)
			sink = writer
		}
	} else {
		defer st.Close()
		usage = st.TokensSince
		writer = pipeline.NewAsyncWriter(&bridge.Inserter{Store: st, Sinks: exts.Audit, Logf: logf}, 4096, logf)
		sink = writer
		linker := &correlate.Linker{Store: st, Logf: logf}
		go linker.Run(ctx, time.Second)
		approver = &approval.Store{St: st, Wait: settings.AskTimeout, Local: true, Logf: logf}
		bot := &telegram.Bot{St: st, Path: telegram.Path(), API: os.Getenv("MONITOR_TELEGRAM_API"), Logf: logf}
		go bot.Run(ctx)
		host := &approval.Host{St: st, Notify: settings.AskNotify, UIURL: uiURL, Logf: logf, Watchers: []approval.Watcher{bot}}
		go host.Run(ctx)
		go runRetention(ctx, st, settings.Retention)
		if settings.ResolveDestIP {
			res := &destip.Resolver{Store: st, Logf: logf}
			go res.Run(ctx, 2*time.Second)
		}
		if otlpURL != "" {
			exp := &otlp.Exporter{Endpoint: settings.OTLPEndpoint, Headers: settings.OTLPHeaders, Source: st, Version: Version, Logf: logf}
			go exp.Run(ctx, 2*time.Second)
		}
	}

	proxy := mcp.NewHTTPProxy(mcp.HTTPConfig{
		Upstream: func(name string) (*url.URL, bool) {
			u, ok := registry.Lookup(name)
			if ok && pointsAt(u, *addr) {
				logf("%s: upstream %s points back at this proxy; refusing to loop", name, u)
				return nil, false
			}
			return u, ok
		},
		Policy:   watcher.Current,
		Sink:     sink,
		Logf:     logf,
		Capture:  toolCapture,
		Approver: approver,
		Hook:     hook,

		InjectionScan: settings.InjectionScan,
		InjectionWarn: settings.InjectionWarn,
		Usage:         usage,
	})

	apiSrv := &api.Server{
		Store:       st,
		Policy:      watcher.Current,
		PolicyError: watcher.LoadError,
		Info: api.Info{
			Version: Version, PolicyPath: *policyPath, DBPath: config.DBPath(),
			ServersPath: *servers, ProxyAddr: *addr, ConfigPath: config.SettingsPath(),
			CaptureContent: settings.CaptureTools || settings.CapturePrompts,
			CaptureTools:   settings.CaptureTools, CapturePrompts: settings.CapturePrompts,
			MaxContentBytes: settings.MaxContentBytes, RedactCategories: settings.SensitiveCategories,
			RedactLanguages: redact.ActiveLanguages(),
			Retention:       config.FormatRetention(settings.Retention), OTLPEndpoint: otlpURL,
			AskTimeoutS: int(settings.AskTimeout.Seconds()), HookAsk: settings.HookAsk,
			InjectionScan: settings.InjectionScan, InjectionWarn: settings.InjectionWarn,
			SelfProtection: settings.SelfProtection, MaskSecrets: settings.MaskSecrets,
			ResolveDestIP: settings.ResolveDestIP,
		},
		Remotes: registry.Names,
		Token:   newToken(),
		AskIn: func() (string, int) {
			s, err := config.LoadSettings()
			if err != nil {
				return settings.HookAsk, int(settings.AskTimeout.Seconds())
			}
			return s.HookAsk, int(s.AskTimeout.Seconds())
		},
		SetAskIn: func(mode string) (string, error) { return setHookAsk(mode, 0, false) },
		Telegram: func() string {
			if c, _ := telegram.Load(telegram.Path()); c != nil {
				return c.Bot
			}
			return ""
		},
		Logf:  logf,
		Auth:  exts.Auth,
		Authz: exts.Authz,
		Audit: func(e ext.AuditEvent) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			bridge.Record(ctx, exts.Audit, []ext.AuditEvent{e}, logf)
		},
		Build: api.Build{Name: exts.Name, Version: Version, About: exts.About},
	}
	llmProxy := llm.New(llm.Config{Upstreams: upstreams, Policy: watcher.Current, Sink: sink, Logf: logf,
		Capture: promptCapture, Approver: approver, Hook: hook, State: exts.State,
		InjectionScan: settings.InjectionScan, InjectionWarn: settings.InjectionWarn,
		MaskSecrets: settings.MaskSecrets, Usage: usage})

	mux := http.NewServeMux()
	mux.Handle(mcp.RoutePrefix, proxy)
	for _, prefix := range llmProxy.Prefixes() {
		mux.Handle(prefix, llmProxy)
	}
	mux.Handle("/api/", apiSrv.Handler())
	if ar, ok := exts.Auth.(ext.AuthRoutes); ok {
		mux.Handle("/auth/", ar.AuthHandler())
	}
	mux.Handle("/", web.Handler())

	srv := &http.Server{
		Addr:              *addr,
		Handler:           localOnly(mux),
		ReadHeaderTimeout: 10 * time.Second,
		// No write timeout: SSE streams and slow tools can run for minutes.
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error()+serveHint(err))
		return 1
	}
	logf("web UI: %s", uiURL)
	logSettings(settings, otlpURL)
	logf("proxying remote MCP servers at http://%s%s<name> (%d configured in %s)", *addr, mcp.RoutePrefix, len(registry.Names()), *servers)
	logf("LLM proxy: export ANTHROPIC_BASE_URL=http://%s/anthropic  OPENAI_BASE_URL=http://%s/openai/v1  (or: eval \"$(monitor env)\")", *addr, *addr)
	if *open {
		openBrowser(uiURL)
	}

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			logf("server: %v", err)
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	if writer != nil {
		writer.Close(2 * time.Second)
	}
	return 0
}

// settingsFlags are the flags that override config.yaml and the environment.
type settingsFlags struct {
	tools      *bool
	content    *bool // old name of --capture-tools
	prompts    *bool
	retention  *string
	otlp       *string
	otlpHeader *headerList
	askTimeout *string
}

type headerList []string

func (h *headerList) String() string     { return strings.Join(*h, ",") }
func (h *headerList) Set(v string) error { *h = append(*h, v); return nil }

func addSettingsFlags(fs *flag.FlagSet, serve bool) *settingsFlags {
	sf := &settingsFlags{
		tools:      fs.Bool("capture-tools", false, "store tool arguments and results (redacted); also MONITOR_CAPTURE_TOOLS or capture.tools in config.yaml"),
		content:    fs.Bool("capture-content", false, "old name of --capture-tools"),
		prompts:    fs.Bool("capture-prompts", false, "store LLM prompts and model output (redacted); also MONITOR_CAPTURE_PROMPTS or capture.prompts in config.yaml"),
		askTimeout: fs.String("ask-timeout", "", "how long a call under an ask rule waits for approval (default 60s)"),
	}
	if serve {
		sf.retention = fs.String("retention", "", "how long to keep recorded requests, e.g. 30d, 12h or off (default 30d)")
		sf.otlp = fs.String("otlp-endpoint", "", "export spans to this OTLP/HTTP collector, e.g. http://localhost:4318")
		sf.otlpHeader = &headerList{}
		fs.Var(sf.otlpHeader, "otlp-header", "header for the OTLP collector, KEY=VALUE (repeatable)")
	}
	return sf
}

// resolve loads config.yaml and the environment, then applies the flags
// that were given (flag > env > config file > default).
func (sf *settingsFlags) resolve(fs *flag.FlagSet) (config.Settings, error) {
	s, err := config.LoadSettings()
	if err != nil {
		return s, err
	}
	var ferr error
	fs.Visit(func(f *flag.Flag) {
		if ferr != nil {
			return
		}
		switch f.Name {
		case "capture-tools":
			s.CaptureTools = *sf.tools
		case "capture-content":
			s.CaptureTools = *sf.content
		case "capture-prompts":
			s.CapturePrompts = *sf.prompts
		case "retention":
			s.Retention, ferr = config.ParseRetention(*sf.retention)
		case "otlp-endpoint":
			s.OTLPEndpoint = *sf.otlp
		case "otlp-header":
			if s.OTLPHeaders == nil {
				s.OTLPHeaders = map[string]string{}
			}
			for _, h := range *sf.otlpHeader {
				k, v, ok := strings.Cut(h, "=")
				if !ok || strings.TrimSpace(k) == "" {
					ferr = fmt.Errorf("--otlp-header %q: expected KEY=VALUE", h)
					return
				}
				s.OTLPHeaders[strings.TrimSpace(k)] = v
			}
		case "ask-timeout":
			s.AskTimeout, ferr = config.ParseAskTimeout(*sf.askTimeout)
		}
		if ferr != nil {
			ferr = fmt.Errorf("--%s: %w", f.Name, ferr)
		}
	})
	return s, ferr
}

// configureRedaction applies the special-category settings and loads the
// language packs (built in, plus $MONITOR_HOME/redact/*.yaml).
func configureRedaction(s config.Settings) error {
	redact.SetCategories(s.SensitiveCategories)
	return redact.Configure(redact.Options{Languages: s.RedactLanguages, Dir: config.RedactDir()})
}

// configureRedactionLenient is configureRedaction for processes that must
// keep running (the MCP wrapper, the Claude Code hook): a broken pack is
// logged, and the built-in packs are used.
func configureRedactionLenient(s config.Settings) {
	if err := configureRedaction(s); err != nil {
		logf("redaction: %v; using the built-in language packs", err)
		if err := redact.Configure(redact.Options{Languages: s.RedactLanguages}); err != nil {
			_ = redact.Configure(redact.Options{})
		}
	}
}

func logSettings(s config.Settings, otlpURL string) {
	if s.Source != "" {
		logf("settings from %s", s.Source)
	}
	onOff := func(b bool) string {
		if b {
			return "ON"
		}
		return "off"
	}
	logf("content capture: tools %s, prompts %s", onOff(s.CaptureTools), onOff(s.CapturePrompts))
	if s.CaptureTools || s.CapturePrompts {
		cats := "off"
		if s.SensitiveCategories {
			cats = "on (" + strings.Join(redact.ActiveLanguages(), ", ") + ")"
		}
		logf("redaction: always on; special categories %s; at most %d KB per field", cats, s.MaxContentBytes>>10)
		if s.CaptureTools {
			logf("MCP servers record content only if their `monitor wrap` also has it on (capture.tools in config.yaml)")
		}
	} else {
		logf("only metadata and argument hashes are stored")
	}
	logf("retention: %s", config.FormatRetention(s.Retention))
	if otlpURL != "" {
		logf("OTLP export: %s (captured content is never exported)", otlpURL)
	}
}

// runRetention deletes old records at start and then every hour.
func runRetention(ctx context.Context, st *sqlite.Store, keep time.Duration) {
	if keep <= 0 {
		return
	}
	prune := func() {
		n, err := st.Prune(ctx, time.Now().Add(-keep))
		switch {
		case err != nil && ctx.Err() == nil:
			logf("retention: %v", err)
		case n > 0:
			logf("retention: deleted %d requests older than %s", n, config.FormatRetention(keep))
		}
	}
	prune()
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			prune()
		}
	}
}

func newToken() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// localOnly rejects requests that do not come from this machine's own
// pages or tools (see mcp.IsLocalRequest).
func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !mcp.IsLocalRequest(r) {
			http.Error(w, "forbidden: monitor only accepts local requests", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func openBrowser(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	if err := cmd.Start(); err != nil {
		logf("cannot open a browser: %v", err)
	}
}

// pointsAt reports whether u targets the proxy's own address.
func pointsAt(u *url.URL, addr string) bool {
	_, port, _ := net.SplitHostPort(addr)
	p := u.Port()
	if p == "" {
		p = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	h := u.Hostname()
	ip := net.ParseIP(h)
	return p == port && (h == "localhost" || ip != nil && (ip.IsLoopback() || ip.IsUnspecified()))
}
