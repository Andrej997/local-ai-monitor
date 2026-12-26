// Copyright (c) 2026 Andrej Kaločanj Mohači
// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"encoding/xml"
	"fmt"
	"os"
	"strings"
	"testing"
)

type fakeHost struct {
	serviceHost
	ran       []string
	listening bool
	printed   strings.Builder
}

func newFakeHost(t *testing.T, goos string, env map[string]string) *fakeHost {
	f := &fakeHost{}
	f.serviceHost = serviceHost{
		goos: goos, home: t.TempDir(), exe: "/opt/my tools/monitor", uid: 501,
		env: func(k string) string { return env[k] },
		run: func(name string, args ...string) ([]byte, error) {
			c := name + " " + strings.Join(args, " ")
			f.ran = append(f.ran, c)
			if strings.Contains(c, "bootstrap") || strings.Contains(c, "enable --now") {
				f.listening = true
			}
			if strings.HasPrefix(c, "launchctl print") {
				return []byte("\tstate = running\n\tpid = 4242\n"), nil
			}
			if strings.Contains(c, "is-active") {
				return []byte("active\n"), nil
			}
			return nil, nil
		},
		dial: func(string) bool { return f.listening },
	}
	f.serviceHost.out = func(format string, a ...any) { fmt.Fprintf(&f.printed, format, a...) }
	return f
}

func TestServiceLaunchd(t *testing.T) {
	data := t.TempDir() + "/mon & co"
	f := newFakeHost(t, "darwin", map[string]string{"MONITOR_HOME": data})
	if err := f.install([]string{"--retention", "7d"}, false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.unitPath())
	if err != nil {
		t.Fatal(err)
	}
	plist := string(b)
	if err := xml.Unmarshal(b, new(struct{})); err != nil {
		t.Fatalf("plist is not valid XML: %v\n%s", err, plist)
	}
	for _, want := range []string{
		"<string>/opt/my tools/monitor</string>", "<string>serve</string>", "<string>--retention</string>",
		"<key>MONITOR_HOME</key>", "<string>" + xmlEscape(data) + "</string>", "<string>" + xmlEscape(data) + "/serve.log</string>",
		"<key>KeepAlive</key>", "<key>RunAtLoad</key>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("plist lacks %q:\n%s", want, plist)
		}
	}
	if got := strings.Join(f.ran, "\n"); !strings.Contains(got, "launchctl bootstrap gui/501 "+f.unitPath()) {
		t.Errorf("commands:\n%s", got)
	}
	if !strings.Contains(f.printed.String(), "http://127.0.0.1:8787/") {
		t.Errorf("output: %s", f.printed.String())
	}

	f.printed.Reset()
	if err := f.status(); err != nil || !strings.Contains(f.printed.String(), "running, pid 4242") {
		t.Fatalf("status: %v %s", err, f.printed.String())
	}
	if err := f.restart(); err != nil || f.ran[len(f.ran)-1] != "launchctl kickstart -k gui/501/"+serviceLabel {
		t.Fatalf("restart: %v %v", err, f.ran)
	}
	if err := f.uninstall(false); err != nil {
		t.Fatal(err)
	}
	if f.installed() {
		t.Fatal("plist still there")
	}
}

func TestServiceSystemd(t *testing.T) {
	f := newFakeHost(t, "linux", map[string]string{"XDG_CONFIG_HOME": "", "USER": "ana"})
	if err := f.install([]string{"--addr", "127.0.0.1:9999"}, false); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.unitPath())
	unit := string(b)
	for _, want := range []string{
		`ExecStart="/opt/my tools/monitor" "serve" "--addr" "127.0.0.1:9999"`,
		"Restart=on-failure", "WantedBy=default.target", "StandardOutput=append:" + f.home + "/.monitor/serve.log",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	if !strings.HasSuffix(f.unitPath(), ".config/systemd/user/local-ai-monitor.service") {
		t.Errorf("unit path %s", f.unitPath())
	}
	if got := strings.Join(f.ran, "\n"); got != "systemctl --user daemon-reload\nsystemctl --user enable --now local-ai-monitor.service" {
		t.Errorf("commands:\n%s", got)
	}
	if !strings.Contains(f.printed.String(), "http://127.0.0.1:9999/") || !strings.Contains(f.printed.String(), "enable-linger ana") {
		t.Errorf("output: %s", f.printed.String())
	}
}

func TestServiceRefusesBusyPortAndGoRun(t *testing.T) {
	f := newFakeHost(t, "darwin", nil)
	f.listening = true // a monitor serve started by hand
	if err := f.install(nil, false); err == nil || !strings.Contains(err.Error(), "already listens") {
		t.Fatalf("busy port: %v", err)
	}
	if f.installed() || len(f.ran) != 0 {
		t.Fatal("changed something")
	}
	f.listening = false
	f.exe = "/var/folders/x/go-build123/b001/exe/monitor"
	if err := f.install(nil, false); err == nil || !strings.Contains(err.Error(), "go run") {
		t.Fatalf("go run binary: %v", err)
	}
}

func TestServiceDryRun(t *testing.T) {
	f := newFakeHost(t, "linux", nil)
	if err := f.install(nil, true); err != nil {
		t.Fatal(err)
	}
	if f.installed() || len(f.ran) != 0 || !strings.Contains(f.printed.String(), "would run: systemctl --user enable --now") {
		t.Fatalf("dry run changed something or printed: %s", f.printed.String())
	}
}

func TestSystemdQuote(t *testing.T) {
	if got := systemdQuote(`a "b" 50% c\d`); got != `"a \"b\" 50%% c\\d"` {
		t.Fatal(got)
	}
}

func TestServiceCopiesBinaryOutOfProtectedFolder(t *testing.T) {
	f := newFakeHost(t, "darwin", nil)
	f.exe = f.home + "/Desktop/projects/monitor/bin/monitor"
	if err := os.MkdirAll(f.home+"/Desktop/projects/monitor/bin", 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(f.exe, []byte("v1"), 0o755)
	if err := f.install(nil, false); err != nil {
		t.Fatal(err)
	}
	copyPath := f.home + "/.monitor/bin/monitor"
	if b, _ := os.ReadFile(copyPath); string(b) != "v1" {
		t.Fatalf("copy: %q", b)
	}
	plist, _ := os.ReadFile(f.unitPath())
	if !strings.Contains(string(plist), "<string>"+copyPath+"</string>") || strings.Contains(string(plist), "Desktop") {
		t.Fatalf("plist should run the copy:\n%s", plist)
	}
	os.WriteFile(f.exe, []byte("v2"), 0o755) // rebuilt
	if err := f.restart(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(copyPath); string(b) != "v2" {
		t.Fatalf("restart did not refresh the copy: %q", b)
	}
	if err := f.uninstall(false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(copyPath); !os.IsNotExist(err) {
		t.Fatal("copy left behind")
	}
	// Linux has no such restriction.
	l := newFakeHost(t, "linux", nil)
	l.exe = l.home + "/Desktop/monitor"
	if l.serviceExe() != l.exe {
		t.Fatal("linux must run the binary in place")
	}
}
