package tunnels

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"net-merge/internal/engine"
	"net-merge/internal/nics"
	"net-merge/internal/state"
	"net-merge/internal/xray"
)

// TestMain lets the test binary stand in for xray, as in the xray package's tests.
func TestMain(m *testing.M) {
	if os.Getenv("NM_FAKE_XRAY") != "" {
		cfg, _ := io.ReadAll(os.Stdin)
		for _, a := range os.Args {
			if a == "-test" {
				fmt.Println("Configuration OK.")
				os.Exit(0)
			}
		}
		var c struct {
			Inbounds []struct{ Port int } `json:"inbounds"`
		}
		json.Unmarshal(cfg, &c)
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", c.Inbounds[0].Port))
		if err != nil {
			os.Exit(4)
		}
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}
	os.Exit(m.Run())
}

const (
	uuid = "11111111-2222-3333-4444-555555555555"
	pinA = "e4aa7ea894c9514ca42831cb0c7548a8eabd5e6f588702b9989790c4985d1b2f"
	pinB = "0000000000000000000000000000000000000000000000000000000000000001"
)

func nic(name, ip string) nics.Nic {
	return nics.Nic{Name: name, Index: 1, IP: net.ParseIP(ip).To4(), Weight: 1}
}

func profile(t *testing.T, server, pin string) xray.Profile {
	t.Helper()
	p, err := xray.ParseLink("vless://" + uuid + "@" + server + ":443?security=tls&sni=zoom.us&allowInsecure=1")
	if err != nil {
		t.Fatal(err)
	}
	if pin != "" {
		p.PinnedPeerCertSHA256 = []string{pin}
	}
	return p
}

type logs struct {
	mu sync.Mutex
	l  []string
}

func (l *logs) logf(f string, a ...any) {
	l.mu.Lock()
	l.l = append(l.l, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}
func (l *logs) has(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.l {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

func setup(t *testing.T, ns ...nics.Nic) (*Runner, *engine.Scheduler, *logs) {
	t.Helper()
	t.Setenv("NM_FAKE_XRAY", "1")
	sched := engine.NewScheduler(ns)
	lg := &logs{}
	r := New(Config{Sched: sched, Binary: os.Args[0], Logf: lg.logf, Backoff: 20 * time.Millisecond, ReadyTimeout: 3 * time.Second})
	t.Cleanup(r.Close)
	return r, sched, lg
}

func profiles(t *testing.T, mode string, pr xray.Profile, assign map[string]int) state.Profiles {
	t.Helper()
	var p state.Profiles
	id, err := p.Add(pr)
	if err != nil {
		t.Fatal(err)
	}
	p.Mode = mode
	p.DefaultProfile = id
	for name, n := range assign {
		p.Assign(name, id, n)
	}
	return p
}

func waitUp(t *testing.T, r *Runner, n int) {
	t.Helper()
	for i := 0; i < 500; i++ {
		up := 0
		for _, s := range r.Statuses() {
			if s.State == xray.StateUp {
				up++
			}
		}
		if up == n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("wanted %d instances up, have %+v", n, r.Statuses())
}

func TestTunnelModeRunsOneInstancePerAdapter(t *testing.T) {
	ns := []nics.Nic{nic("wifi", "127.0.0.2"), nic("eth", "127.0.0.3")}
	r, sched, _ := setup(t, ns...)
	p := profiles(t, state.ModeTunnel, profile(t, "203.0.113.5", pinA), nil)

	r.Apply(p, ns)
	waitUp(t, r, 2)
	addrs := map[string]bool{}
	for _, n := range []string{"wifi", "eth"} {
		x, ok := sched.EgressOf(n).(*engine.XrayEgress)
		if !ok {
			t.Fatalf("%s: egress is %T, want a tunnel", n, sched.EgressOf(n))
		}
		addrs[x.Addr] = true
	}
	if len(addrs) != 2 {
		t.Error("each adapter needs its own Xray instance")
	}
	for _, s := range r.Statuses() {
		if s.State != xray.StateUp {
			t.Errorf("%s is %s", s.Key, s.State)
		}
	}

	// Applying the same thing again must not restart anything.
	before := sched.EgressOf("wifi")
	r.Apply(p, ns)
	if sched.EgressOf("wifi") != before {
		t.Error("an unchanged adapter was restarted")
	}

	// Back to direct mode: instances stop, adapters go back to direct egress.
	p.Mode = state.ModeDirect
	r.Apply(p, ns)
	if len(r.Statuses()) != 0 {
		t.Errorf("instances still running in direct mode: %+v", r.Statuses())
	}
	if _, ok := sched.EgressOf("wifi").(engine.DirectEgress); !ok {
		t.Errorf("wifi egress after direct mode: %T", sched.EgressOf("wifi"))
	}
}

func TestMixedModeTunnelsOnlyAssignedAdapters(t *testing.T) {
	ns := []nics.Nic{nic("wifi", "127.0.0.2"), nic("eth", "127.0.0.3")}
	r, sched, _ := setup(t, ns...)
	var p state.Profiles
	id, _ := p.Add(profile(t, "203.0.113.5", pinA))
	p.Mode = state.ModeMixed
	p.Assign("wifi", id, 1) // no default profile: eth stays direct
	r.Apply(p, ns)
	waitUp(t, r, 1)
	if _, ok := sched.EgressOf("wifi").(*engine.XrayEgress); !ok {
		t.Errorf("wifi: %T", sched.EgressOf("wifi"))
	}
	if _, ok := sched.EgressOf("eth").(engine.DirectEgress); !ok {
		t.Errorf("eth should stay direct in mixed mode: %T", sched.EgressOf("eth"))
	}
}

func TestSeveralInstancesPerAdapterArePooled(t *testing.T) {
	ns := []nics.Nic{nic("wifi", "127.0.0.2")}
	r, sched, _ := setup(t, ns...)
	r.Apply(profiles(t, state.ModeTunnel, profile(t, "203.0.113.5", pinA), map[string]int{"wifi": 3}), ns)
	waitUp(t, r, 3)
	if _, ok := sched.EgressOf("wifi").(*engine.PoolEgress); !ok {
		t.Errorf("egress is %T, want a pool over the 3 instances", sched.EgressOf("wifi"))
	}
}

func TestChangedProfileRestartsTheTunnel(t *testing.T) {
	ns := []nics.Nic{nic("wifi", "127.0.0.2")}
	r, sched, _ := setup(t, ns...)
	p := profiles(t, state.ModeTunnel, profile(t, "203.0.113.5", pinA), nil)
	r.Apply(p, ns)
	waitUp(t, r, 1)
	old := sched.EgressOf("wifi").(*engine.XrayEgress).Addr

	// Only the pinned certificate differs. A comparison that looked at the profile's printable
	// form would miss this and keep running the old tunnel.
	p.Profiles[0].PinnedPeerCertSHA256 = []string{pinB}
	r.Apply(p, ns)
	waitUp(t, r, 1)
	if now := sched.EgressOf("wifi").(*engine.XrayEgress).Addr; now == old {
		t.Error("a changed pin did not restart the tunnel")
	}
}

func TestVanishedAdapterLosesItsInstance(t *testing.T) {
	ns := []nics.Nic{nic("wifi", "127.0.0.2"), nic("eth", "127.0.0.3")}
	r, _, _ := setup(t, ns...)
	p := profiles(t, state.ModeTunnel, profile(t, "203.0.113.5", pinA), nil)
	r.Apply(p, ns)
	waitUp(t, r, 2)
	r.Apply(p, ns[:1]) // the cable is pulled
	if got := r.Statuses(); len(got) != 1 || got[0].Adapter != "wifi" {
		t.Errorf("after eth vanished: %+v", got)
	}
}

// An adapter that is meant to be tunnelled but cannot be must carry nothing, not go out directly.
func TestUnpinnedProfileFailsClosed(t *testing.T) {
	ns := []nics.Nic{nic("wifi", "127.0.0.2")}
	r, sched, lg := setup(t, ns...)
	p := profiles(t, state.ModeTunnel, profile(t, "203.0.113.5", ""), nil) // asked to skip verification, never pinned
	r.Apply(p, ns)
	if _, ok := sched.EgressOf("wifi").(engine.FailEgress); !ok {
		t.Fatalf("egress is %T; an adapter whose tunnel cannot start must fail closed", sched.EgressOf("wifi"))
	}
	if len(r.Statuses()) != 0 {
		t.Error("an instance was started for an unpinned profile")
	}
	if err := r.Failures()["wifi"]; err == nil || !strings.Contains(err.Error(), "pin") {
		t.Errorf("failure reason: %v", err)
	}
	// Not retried on every re-scan: only a change of profile can fix it.
	r.Apply(p, ns)
	r.Apply(p, ns)
	if n := lg.has("cannot start"); n != 1 {
		t.Errorf("logged %d times, want once", n)
	}
}

func TestTransientFailureIsRetried(t *testing.T) {
	old := retryAfter
	retryAfter = 40 * time.Millisecond
	defer func() { retryAfter = old }()

	ns := []nics.Nic{nic("wifi", "127.0.0.2")}
	r, sched, lg := setup(t, ns...)
	r.cfg.Resolvers = []string{"127.0.0.1:9"} // nothing answers: the lookup fails
	p := profiles(t, state.ModeTunnel, profile(t, "server.example", pinA), nil)

	r.Apply(p, ns)
	if _, ok := sched.EgressOf("wifi").(engine.FailEgress); !ok {
		t.Fatalf("egress is %T", sched.EgressOf("wifi"))
	}
	r.Apply(p, ns) // too soon
	if n := lg.has("cannot start"); n != 1 {
		t.Errorf("retried before the wait: %d attempts", n)
	}
	time.Sleep(80 * time.Millisecond)
	r.Apply(p, ns)
	if n := lg.has("cannot start"); n != 2 {
		t.Errorf("a failed lookup was not retried: %d attempts", n)
	}
}

func TestResolveLiteralNeedsNoDNS(t *testing.T) {
	r, _, _ := setup(t, nic("wifi", "127.0.0.2"))
	got, err := r.resolve(nic("wifi", "127.0.0.2"), "198.51.100.7")
	if err != nil || got != "198.51.100.7" {
		t.Errorf("%q %v", got, err)
	}
}
