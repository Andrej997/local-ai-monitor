// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// The background service runs `monitor serve` at login and restarts it if
// it stops: a launchd agent on macOS, a systemd user unit on Linux.
const (
	serviceLabel = "io.github.andrej997.local-ai-monitor" // launchd
	serviceUnit  = "local-ai-monitor.service"             // systemd
)

// serviceHost is what the service commands touch, so tests can fake it.
type serviceHost struct {
	goos string
	home string // the user's home directory
	exe  string // absolute path of the monitor binary
	uid  int
	env  func(string) string
	run  func(name string, args ...string) ([]byte, error)
	dial func(addr string) bool // is something listening there?
	out  func(format string, a ...any)
}

func realServiceHost() (serviceHost, error) {
	h := serviceHost{
		goos: runtime.GOOS, uid: os.Getuid(), env: os.Getenv,
		run: func(name string, args ...string) ([]byte, error) {
			return exec.Command(name, args...).CombinedOutput()
		},
		dial: func(addr string) bool {
			c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
			if err == nil {
				c.Close()
			}
			return err == nil
		},
		out: func(format string, a ...any) { fmt.Printf(format, a...) },
	}
	var err error
	if h.home, err = os.UserHomeDir(); err != nil {
		return h, err
	}
	exe, err := os.Executable()
	if err != nil {
		return h, err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return h, err
	}
	h.exe = exe
	return h, nil
}

func runService(args []string) int {
	usage := func() {
		fmt.Fprint(os.Stderr, `usage: monitor service install [--dry-run] [-- serve flags...]
       monitor service uninstall [--dry-run]
       monitor service status | restart

Runs "monitor serve" in the background: started at login, restarted if it
stops (macOS: launchd agent, Linux: systemd user unit). Its log goes to
$MONITOR_HOME/serve.log. After rebuilding or updating the binary, run
"monitor service restart". On macOS a binary in Desktop, Documents or
Downloads is copied to $MONITOR_HOME/bin, because background services
cannot read those folders.
`)
	}
	if len(args) == 0 {
		usage()
		return 2
	}
	h, err := realServiceHost()
	if err != nil {
		fmt.Fprintln(os.Stderr, "service:", err)
		return 1
	}
	if h.goos != "darwin" && h.goos != "linux" {
		fmt.Fprintf(os.Stderr, "service: not supported on %s yet; run \"monitor serve\" yourself (e.g. from Task Scheduler)\n", h.goos)
		return 1
	}
	fs := flag.NewFlagSet("service "+args[0], flag.ContinueOnError)
	dry := fs.Bool("dry-run", false, "print what would be written and run, change nothing")
	fs.Usage = usage
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	switch args[0] {
	case "install":
		err = h.install(fs.Args(), *dry)
	case "uninstall":
		err = h.uninstall(*dry)
	case "status":
		err = h.status()
	case "restart":
		err = h.restart()
	default:
		usage()
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "service:", err)
		return 1
	}
	return 0
}

// dataHome is $MONITOR_HOME as the service will see it.
func (h serviceHost) dataHome() string {
	if v := h.env("MONITOR_HOME"); v != "" {
		return v
	}
	return filepath.Join(h.home, ".monitor")
}

func (h serviceHost) logPath() string { return filepath.Join(h.dataHome(), "serve.log") }

func (h serviceHost) unitPath() string {
	if h.goos == "darwin" {
		return filepath.Join(h.home, "Library", "LaunchAgents", serviceLabel+".plist")
	}
	base := h.env("XDG_CONFIG_HOME")
	if base == "" {
		base = filepath.Join(h.home, ".config")
	}
	return filepath.Join(base, "systemd", "user", serviceUnit)
}

// serviceEnv is the environment the service needs from this shell: where
// the data and settings live. A service does not see the shell's variables;
// everything else comes from config.yaml.
func (h serviceHost) serviceEnv() [][2]string {
	var out [][2]string
	for _, k := range []string{"MONITOR_HOME", "MONITOR_CONFIG", "MONITOR_POLICY", "MONITOR_DB", "MONITOR_SERVERS"} {
		if v := h.env(k); v != "" {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}

// listenAddr is the --addr among the serve flags, or the default.
func listenAddr(serveArgs []string) string {
	for i, a := range serveArgs {
		if v, ok := strings.CutPrefix(a, "--addr="); ok {
			return v
		}
		if v, ok := strings.CutPrefix(a, "-addr="); ok {
			return v
		}
		if (a == "--addr" || a == "-addr") && i+1 < len(serveArgs) {
			return serveArgs[i+1]
		}
	}
	return DefaultAddr
}

// protectedDir reports whether macOS keeps background services out of p:
// a launchd agent cannot read the Desktop, Documents or Downloads folders
// (or iCloud Drive) without a privacy prompt it has no way to show, so a
// binary there starts and then hangs without a word.
func (h serviceHost) protectedDir(p string) bool {
	if h.goos != "darwin" {
		return false
	}
	for _, d := range []string{"Desktop", "Documents", "Downloads", filepath.Join("Library", "Mobile Documents")} {
		base := filepath.Join(h.home, d)
		if p == base || strings.HasPrefix(p, base+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// serviceExe is the binary the service runs: this one, or, when this one is
// in a protected folder, a copy in $MONITOR_HOME/bin.
func (h serviceHost) serviceExe() string {
	if h.protectedDir(h.exe) {
		return filepath.Join(h.dataHome(), "bin", "monitor")
	}
	return h.exe
}

// copyExe refreshes the copy that serviceExe points at, if there is one.
func (h serviceHost) copyExe() error {
	dst := h.serviceExe()
	if dst == h.exe {
		return nil
	}
	b, err := os.ReadFile(h.exe)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, dst) // the running service keeps the old file until restarted
}

func (h serviceHost) unitFile(serveArgs []string) string {
	argv := append([]string{h.serviceExe(), "serve"}, serveArgs...)
	if h.goos == "darwin" {
		return launchdPlist(argv, h.serviceEnv(), h.logPath())
	}
	return systemdUnit(argv, h.serviceEnv(), h.logPath())
}

func (h serviceHost) install(serveArgs []string, dry bool) error {
	if strings.Contains(h.exe, "go-build") {
		return fmt.Errorf("%s looks like a temporary \"go run\" binary; install with \"go install\" or \"make build\" first", h.exe)
	}
	path, content, addr := h.unitPath(), h.unitFile(serveArgs), listenAddr(serveArgs)
	if h.protectedDir(h.dataHome()) {
		return fmt.Errorf("MONITOR_HOME (%s) is in a folder macOS keeps background services out of; move it", h.dataHome())
	}
	if dry {
		if h.serviceExe() != h.exe {
			h.out("would copy %s to %s (macOS keeps background services out of that folder)\n", h.exe, h.serviceExe())
		}
		h.out("would write %s:\n\n%s\n", path, content)
		for _, c := range h.startCommands(path) {
			h.out("would run: %s\n", strings.Join(c, " "))
		}
		return nil
	}
	// A `monitor serve` started by hand holds the port: the service would
	// fail and restart forever.
	if !h.installed() && h.dial(addr) {
		return fmt.Errorf("something already listens on %s (a \"monitor serve\" you started?); stop it, then run this again", addr)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(h.dataHome(), 0o700); err != nil {
		return err
	}
	if err := h.copyExe(); err != nil {
		return fmt.Errorf("copy the binary: %w", err)
	}
	if h.serviceExe() != h.exe {
		h.out("The service runs a copy, %s: macOS keeps background services out of %s.\n", h.serviceExe(), filepath.Dir(h.exe))
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return err
	}
	if h.goos == "darwin" {
		// Replace a loaded older version; "not loaded" is fine.
		_, _ = h.run("launchctl", "bootout", h.launchdTarget())
	}
	for _, c := range h.startCommands(path) {
		if out, err := h.run(c[0], c[1:]...); err != nil {
			return fmt.Errorf("%s: %v: %s", strings.Join(c, " "), err, strings.TrimSpace(string(out)))
		}
	}
	h.out("Installed %s\n", path)
	up := false
	for i := 0; i < 20 && !up; i++ {
		if up = h.dial(addr); !up {
			time.Sleep(250 * time.Millisecond)
		}
	}
	if !up {
		return fmt.Errorf("the service did not start listening on %s; see %s", addr, h.logPath())
	}
	h.out("Running: web UI at http://%s/ (log: %s)\nIt starts at login; after updating the binary run \"monitor service restart\".\n", addr, h.logPath())
	if h.goos == "linux" {
		h.out("To keep it running after you log out: loginctl enable-linger %s\n", h.env("USER"))
	}
	return nil
}

func (h serviceHost) startCommands(path string) [][]string {
	if h.goos == "darwin" {
		return [][]string{{"launchctl", "bootstrap", "gui/" + strconv.Itoa(h.uid), path}}
	}
	return [][]string{
		{"systemctl", "--user", "daemon-reload"},
		{"systemctl", "--user", "enable", "--now", serviceUnit},
	}
}

func (h serviceHost) launchdTarget() string {
	return "gui/" + strconv.Itoa(h.uid) + "/" + serviceLabel
}

func (h serviceHost) installed() bool {
	_, err := os.Stat(h.unitPath())
	return err == nil
}

func (h serviceHost) uninstall(dry bool) error {
	path := h.unitPath()
	var cmds [][]string
	if h.goos == "darwin" {
		cmds = [][]string{{"launchctl", "bootout", h.launchdTarget()}}
	} else {
		cmds = [][]string{{"systemctl", "--user", "disable", "--now", serviceUnit}}
	}
	if dry {
		for _, c := range cmds {
			h.out("would run: %s\n", strings.Join(c, " "))
		}
		h.out("would remove %s\n", path)
		return nil
	}
	if !h.installed() {
		h.out("Not installed (%s does not exist).\n", path)
		return nil
	}
	for _, c := range cmds {
		_, _ = h.run(c[0], c[1:]...) // already stopped is fine
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	if exe := h.serviceExe(); exe != h.exe {
		_ = os.Remove(exe)
	}
	if h.goos == "linux" {
		_, _ = h.run("systemctl", "--user", "daemon-reload")
	}
	h.out("Stopped and removed %s\n", path)
	return nil
}

func (h serviceHost) status() error {
	if !h.installed() {
		h.out("Not installed. Run \"monitor service install\".\n")
		return nil
	}
	state := "stopped"
	if h.goos == "darwin" {
		out, err := h.run("launchctl", "print", h.launchdTarget())
		switch {
		case err != nil:
			state = "not loaded (log in again, or run \"monitor service install\")"
		case strings.Contains(string(out), "state = running"):
			state = "running"
			for _, line := range strings.Split(string(out), "\n") {
				if pid, ok := strings.CutPrefix(strings.TrimSpace(line), "pid = "); ok {
					state += ", pid " + pid
					break
				}
			}
		}
	} else {
		out, _ := h.run("systemctl", "--user", "is-active", serviceUnit)
		if s := strings.TrimSpace(string(out)); s != "" {
			state = s
		}
	}
	h.out("Service: %s\nUnit:    %s\nLog:     %s\n", state, h.unitPath(), h.logPath())
	return nil
}

func (h serviceHost) restart() error {
	if !h.installed() {
		return errors.New("not installed; run \"monitor service install\"")
	}
	// Pick up a rebuilt binary.
	if err := h.copyExe(); err != nil {
		return fmt.Errorf("copy the binary: %w", err)
	}
	var c []string
	if h.goos == "darwin" {
		c = []string{"launchctl", "kickstart", "-k", h.launchdTarget()}
	} else {
		c = []string{"systemctl", "--user", "restart", serviceUnit}
	}
	if out, err := h.run(c[0], c[1:]...); err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(c, " "), err, strings.TrimSpace(string(out)))
	}
	h.out("Restarted.\n")
	return nil
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(s)
}

func launchdPlist(argv []string, env [][2]string, logPath string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + serviceLabel + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, a := range argv {
		b.WriteString("\t\t<string>" + xmlEscape(a) + "</string>\n")
	}
	b.WriteString("\t</array>\n")
	if len(env) > 0 {
		b.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n")
		for _, kv := range env {
			b.WriteString("\t\t<key>" + xmlEscape(kv[0]) + "</key>\n\t\t<string>" + xmlEscape(kv[1]) + "</string>\n")
		}
		b.WriteString("\t</dict>\n")
	}
	b.WriteString(`	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>ProcessType</key>
	<string>Background</string>
	<key>StandardOutPath</key>
	<string>` + xmlEscape(logPath) + `</string>
	<key>StandardErrorPath</key>
	<string>` + xmlEscape(logPath) + `</string>
</dict>
</plist>
`)
	return b.String()
}

// systemdQuote quotes one word of an ExecStart= or Environment= line.
func systemdQuote(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%").Replace(s)
	return `"` + s + `"`
}

func systemdUnit(argv []string, env [][2]string, logPath string) string {
	words := make([]string, len(argv))
	for i, a := range argv {
		words[i] = systemdQuote(a)
	}
	var b strings.Builder
	b.WriteString("[Unit]\nDescription=local-ai-monitor (web UI, MCP and LLM proxy)\n\n[Service]\n")
	b.WriteString("ExecStart=" + strings.Join(words, " ") + "\n")
	for _, kv := range env {
		b.WriteString("Environment=" + systemdQuote(kv[0]+"="+kv[1]) + "\n")
	}
	b.WriteString("Restart=on-failure\nRestartSec=5\n")
	b.WriteString("StandardOutput=append:" + strings.ReplaceAll(logPath, "%", "%%") + "\n")
	b.WriteString("StandardError=append:" + strings.ReplaceAll(logPath, "%", "%%") + "\n")
	b.WriteString("\n[Install]\nWantedBy=default.target\n")
	return b.String()
}

// serveHint is added to a failed listen: the port is often taken by the
// background service or an earlier `monitor serve`.
func serveHint(err error) string {
	if !strings.Contains(err.Error(), "address already in use") {
		return ""
	}
	return " (is monitor already running? \"monitor service status\" shows the background service)"
}
