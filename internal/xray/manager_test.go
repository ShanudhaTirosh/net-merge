package xray

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for xray: Manager runs os.Args[0] with NM_FAKE_XRAY set.
func TestMain(m *testing.M) {
	if mode := os.Getenv("NM_FAKE_XRAY"); mode != "" {
		fakeXray(mode)
		return
	}
	os.Exit(m.Run())
}

func fakeXray(mode string) {
	cfg, _ := io.ReadAll(os.Stdin)
	isTest := false
	for _, a := range os.Args {
		if a == "-test" {
			isTest = true
		}
	}
	if isTest {
		switch {
		case mode == "reject-all", mode == "legacy-only" && !strings.Contains(string(cfg), `"vnext"`):
			fmt.Println("Failed to start: infra/conf: unknown config shape")
			os.Exit(1)
		}
		fmt.Println("Configuration OK.")
		os.Exit(0)
	}
	if f := os.Getenv("NM_FAKE_LOG"); f != "" {
		if h, err := os.OpenFile(f, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			fmt.Fprintln(h, "run")
			h.Close()
		}
	}
	var c struct {
		Inbounds []struct {
			Port     int `json:"port"`
			Settings struct {
				Accounts []struct{ Pass string } `json:"accounts"`
			} `json:"settings"`
		} `json:"inbounds"`
		Outbounds []struct {
			Settings map[string]any `json:"settings"`
		} `json:"outbounds"`
	}
	json.Unmarshal(cfg, &c)
	// Print the secrets, as a chatty real process might: the manager must not pass them on.
	if id, ok := c.Outbounds[0].Settings["id"]; ok {
		fmt.Println("debug: user id", id)
	}
	fmt.Println("debug: inbound password", c.Inbounds[0].Settings.Accounts[0].Pass)
	switch mode {
	case "exit-now":
		os.Exit(2)
	case "never-listen":
		time.Sleep(time.Minute)
		return
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", c.Inbounds[0].Port))
	if err != nil {
		fmt.Println("listen:", err)
		os.Exit(4)
	}
	if mode == "crash" {
		go func() { time.Sleep(300 * time.Millisecond); os.Exit(3) }()
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		conn.Close()
	}
}

func pinned(t *testing.T) Profile {
	t.Helper()
	p, err := ParseLink(sniLink)
	if err != nil {
		t.Fatal(err)
	}
	p.PinnedPeerCertSHA256 = []string{goodPin}
	return p
}

func newManager(t *testing.T, mode string) (*Manager, *logSink) {
	t.Helper()
	t.Setenv("NM_FAKE_XRAY", mode)
	sink := &logSink{}
	m := &Manager{Binary: os.Args[0], Logf: sink.logf, ReadyTimeout: 3 * time.Second, Backoff: 30 * time.Millisecond}
	t.Cleanup(m.StopAll)
	return m, sink
}

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}
func (l *logSink) all() string { l.mu.Lock(); defer l.mu.Unlock(); return strings.Join(l.lines, "\n") }

func spec(key string, p Profile) Spec {
	return Spec{Key: key, Adapter: key, Profile: p, Interface: "eth-" + key}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestManagerRunsSeveralInstancesAtOnce(t *testing.T) {
	m, _ := newManager(t, "serve")
	a, err := m.Start(spec("wifi#0", pinned(t)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.Start(spec("eth#0", pinned(t)))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both up", func() bool { return a.Up() && b.Up() })
	if a.Addr == b.Addr || a.Pass == b.Pass {
		t.Error("instances must not share a port or a password")
	}
	for _, i := range []*Instance{a, b} {
		c, err := net.DialTimeout("tcp4", i.Addr, time.Second)
		if err != nil {
			t.Fatalf("%s is up but not listening: %v", i.spec.Key, err)
		}
		c.Close()
	}
	if len(m.Statuses()) != 2 {
		t.Errorf("statuses: %+v", m.Statuses())
	}
	pid := a.Status().PID
	if pid == 0 {
		t.Error("no pid reported")
	}
	m.StopAll()
	if _, err := net.DialTimeout("tcp4", a.Addr, 200*time.Millisecond); err == nil {
		t.Error("the process still listens after StopAll")
	}
	if a.Status().State != StateStopped {
		t.Errorf("state after stop: %v", a.Status().State)
	}
}

func TestManagerRestartsACrashedInstance(t *testing.T) {
	m, _ := newManager(t, "crash")
	i, err := m.Start(spec("wifi#0", pinned(t)))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first crash and restart", func() bool { return i.Status().Restarts >= 2 })
	if st := i.Status(); st.LastError == "" {
		t.Error("the reason for the crash should be recorded")
	}
	// While it is down, Up() must be false, so flows go to other adapters.
	sawDown := false
	for k := 0; k < 300 && !sawDown; k++ {
		sawDown = !i.Up()
		time.Sleep(5 * time.Millisecond)
	}
	if !sawDown {
		t.Error("Up() never reported the crashed instance as down")
	}
}

func TestManagerStartupTimeout(t *testing.T) {
	m, _ := newManager(t, "never-listen")
	m.ReadyTimeout = 300 * time.Millisecond
	i, _ := m.Start(spec("wifi#0", pinned(t)))
	waitFor(t, "a timeout", func() bool { return i.Status().Restarts >= 1 })
	if !strings.Contains(i.Status().LastError, "did not start listening") {
		t.Errorf("error: %q", i.Status().LastError)
	}
	if i.Up() {
		t.Error("an instance that never listened must not be up")
	}
}

func TestManagerFallsBackToVNextShape(t *testing.T) {
	m, _ := newManager(t, "legacy-only")
	i, err := m.Start(spec("wifi#0", pinned(t)))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "up with the vnext shape", func() bool { return i.Up() })
	if !i.legacy {
		t.Error("expected the vnext shape to have been chosen")
	}
}

func TestManagerGivesUpOnAConfigXrayRejects(t *testing.T) {
	log := t.TempDir() + "/runs"
	t.Setenv("NM_FAKE_LOG", log)
	m, _ := newManager(t, "reject-all")
	i, _ := m.Start(spec("wifi#0", pinned(t)))
	waitFor(t, "failed state", func() bool { return i.Status().State == StateFailed })
	time.Sleep(150 * time.Millisecond)
	if b, _ := os.ReadFile(log); len(b) != 0 {
		t.Errorf("a rejected config must not be run, let alone restarted in a loop: %q", b)
	}
	if i.Status().Restarts != 0 {
		t.Errorf("restarts = %d", i.Status().Restarts)
	}
}

func TestManagerRefusesUnreadySpecs(t *testing.T) {
	m, _ := newManager(t, "serve")
	unpinned, _ := ParseLink(sniLink)
	if _, err := m.Start(spec("a", unpinned)); !errors.Is(err, ErrNeedsPin) {
		t.Errorf("unpinned allowInsecure profile: %v", err)
	}
	unbound := spec("b", pinned(t))
	unbound.Interface = ""
	if _, err := m.Start(unbound); err == nil {
		t.Error("an instance not bound to an adapter must be refused: it would loop into the TUN")
	}
	if _, err := m.Start(spec("c", pinned(t))); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(spec("c", pinned(t))); err == nil {
		t.Error("a duplicate key must be refused")
	}
	if (&Manager{}).Binary != "" {
		t.Fatal("unexpected")
	}
	if _, err := (&Manager{}).Start(spec("d", pinned(t))); err == nil {
		t.Error("no binary configured must be an error")
	}
}

func TestManagerLogsNeverContainSecrets(t *testing.T) {
	m, sink := newManager(t, "serve")
	i, err := m.Start(spec("wifi#0", pinned(t)))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "up", i.Up)
	waitFor(t, "output captured", func() bool { return len(i.Output()) >= 2 })
	all := sink.all() + "\n" + strings.Join(i.Output(), "\n")
	for _, secret := range []string{testUUID, i.Pass} {
		if strings.Contains(all, secret) {
			t.Fatalf("a secret reached the logs:\n%s", all)
		}
	}
	if !strings.Contains(all, "[id]") || !strings.Contains(all, "[password]") {
		t.Errorf("expected redaction markers in:\n%s", all)
	}
}

func TestManagerStopOne(t *testing.T) {
	m, _ := newManager(t, "serve")
	a, _ := m.Start(spec("a", pinned(t)))
	b, _ := m.Start(spec("b", pinned(t)))
	waitFor(t, "both up", func() bool { return a.Up() && b.Up() })
	m.Stop("a")
	if a.Up() || !b.Up() {
		t.Errorf("stopping one must leave the other alone: a=%v b=%v", a.Up(), b.Up())
	}
	if m.Get("a") != nil || m.Get("b") == nil {
		t.Error("registry wrong after Stop")
	}
}
