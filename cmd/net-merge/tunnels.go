package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"net-merge/internal/engine"
	"net-merge/internal/logx"
	"net-merge/internal/nics"
	"net-merge/internal/state"
	"net-merge/internal/tunnels"
	"net-merge/internal/xray"
)

// tunnelCtl keeps the tunnels in line with profiles.json and the adapters present. It is called at
// start and on every adapter re-scan, so editing profiles (`net-merge profile ...`) takes effect in
// a running instance within a few seconds, without a restart.
type tunnelCtl struct {
	dir     string
	xrayBin string // -xray: use this binary instead of the pinned download
	sched   *engine.Scheduler

	mu       sync.Mutex
	runner   *tunnels.Runner
	bin      string
	builtBin string // the binary the current runner was built with ("" = none, so it fails closed)
	binErr   error
	binTry   time.Time
	lastErr  string // the last profiles.json problem reported, so it is said once
}

func newTunnelCtl(dir, xrayBin string, sched *engine.Scheduler) *tunnelCtl {
	return &tunnelCtl{dir: dir, xrayBin: xrayBin, sched: sched}
}

// binary returns the xray to run, downloading the pinned build (checksum-verified) on first need.
func (t *tunnelCtl) binary() (string, error) {
	if t.xrayBin != "" {
		return t.xrayBin, nil
	}
	if t.bin != "" {
		return t.bin, nil
	}
	if t.binErr != nil && time.Since(t.binTry) < 30*time.Second {
		return "", t.binErr
	}
	t.binTry = time.Now()
	logx.Printf("tunnel mode: getting Xray %s (checksum-verified)...\n", xray.PinnedVersion)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	path, err := (&xray.Fetcher{}).EnsureBinary(ctx, t.dir)
	if err != nil {
		t.binErr = err
		return "", err
	}
	t.bin, t.binErr = path, nil
	return path, nil
}

func (t *tunnelCtl) sync(ns []nics.Nic) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, err := state.LoadProfiles(t.dir)
	if err != nil {
		if msg := err.Error(); msg != t.lastErr {
			t.lastErr = msg
			logx.Printf("warning: %v (keeping what is running)\n", err)
		}
		return
	}
	t.lastErr = ""
	tunnelled := p.Mode == state.ModeTunnel || p.Mode == state.ModeMixed
	if t.runner == nil && !tunnelled {
		return // direct mode and nothing was ever started: nothing to do
	}
	if tunnelled {
		bin, err := t.binary()
		// A runner built without a binary fails closed; rebuild it once the binary is there.
		if t.runner != nil && t.builtBin != bin {
			t.runner.Close()
			t.runner = nil
		}
		if t.runner == nil {
			t.runner = tunnels.New(tunnels.Config{
				Sched: t.sched, Binary: bin, BinaryErr: err,
				Logf: func(f string, a ...any) { logx.Printf(f+"\n", a...) },
			})
			t.builtBin = bin
		}
	}
	if t.runner != nil {
		t.runner.Apply(p, ns)
	}
}

func (t *tunnelCtl) statuses() []xray.Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.runner == nil {
		return nil
	}
	return t.runner.Statuses()
}

func (t *tunnelCtl) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.runner != nil {
		t.runner.Close()
		t.runner = nil
	}
}

// closeTunnels stops the Xray instances. The OS also kills them if net-merge dies (Linux, Windows).
func (c *common) closeTunnels() {
	if c.tun != nil {
		c.tun.close()
	}
}

func formatTunnels(ts []xray.Status) string {
	if len(ts) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("tunnels:\n")
	for _, s := range ts {
		line := fmt.Sprintf("  %-16s %-9s restarts %d  %s", s.Key, s.State, s.Restarts, s.Profile)
		if s.State != xray.StateUp && s.LastError != "" {
			line += "  (" + s.LastError + ")"
		}
		sb.WriteString(line + "\n")
	}
	return sb.String()
}
