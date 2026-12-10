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

	syncMu sync.Mutex // serializes sync and close (including Xray binary downloads)

	mu          sync.Mutex // protects the fields below for non-blocking status reads
	runner      *tunnels.Runner
	bin         string
	builtBin    string // the binary the current runner was built with ("" = none, so it fails closed)
	downloading bool
	binErr      error
	binTry      time.Time
	lastErr     string // the last profiles.json problem reported, so it is said once
	syncRunning bool
	syncPending bool
	closed      bool
}

func newTunnelCtl(dir, xrayBin string, sched *engine.Scheduler) *tunnelCtl {
	return &tunnelCtl{dir: dir, xrayBin: xrayBin, sched: sched}
}

// binary returns the xray to run, downloading the pinned build (checksum-verified) on first need.
// Caller must hold t.syncMu.
func (t *tunnelCtl) binary() (string, error) {
	if t.xrayBin != "" {
		return t.xrayBin, nil
	}
	t.mu.Lock()
	if t.bin != "" {
		bin := t.bin
		t.mu.Unlock()
		return bin, nil
	}
	if t.binErr != nil && time.Since(t.binTry) < 30*time.Second {
		err := t.binErr
		t.mu.Unlock()
		return "", err
	}
	t.binTry = time.Now()
	t.downloading = true
	t.mu.Unlock()

	logx.Printf("tunnel mode: getting Xray %s (checksum-verified)...\n", xray.PinnedVersion)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	path, err := (&xray.Fetcher{}).EnsureBinary(ctx, t.dir)

	t.mu.Lock()
	t.downloading = false
	if err != nil {
		t.binErr = err
		t.mu.Unlock()
		return "", err
	}
	t.bin, t.binErr = path, nil
	t.mu.Unlock()
	return path, nil
}

func (t *tunnelCtl) sync(ns []nics.Nic) {
	t.syncMu.Lock()
	defer t.syncMu.Unlock()

	t.mu.Lock()
	closed := t.closed
	runner := t.runner
	builtBin := t.builtBin
	lastErr := t.lastErr
	t.mu.Unlock()
	if closed {
		return
	}

	p, err := state.LoadProfiles(t.dir)
	if err != nil {
		if msg := err.Error(); msg != lastErr {
			t.mu.Lock()
			t.lastErr = msg
			t.mu.Unlock()
			logx.Printf("warning: %v (keeping what is running)\n", err)
		}
		return
	}
	if lastErr != "" {
		t.mu.Lock()
		t.lastErr = ""
		t.mu.Unlock()
	}

	tunnelled := p.Mode == state.ModeTunnel || p.Mode == state.ModeMixed
	if runner == nil && !tunnelled {
		return // direct mode and nothing was ever started: nothing to do
	}
	if tunnelled {
		bin, err := t.binary()
		// A runner built without a binary fails closed; rebuild it once the binary is there.
		if runner != nil && builtBin != bin {
			runner.Close()
			runner = nil
		}
		if runner == nil {
			runner = tunnels.New(tunnels.Config{
				Sched: t.sched, Binary: bin, BinaryErr: err,
				Logf: func(f string, a ...any) { logx.Printf(f+"\n", a...) },
			})
			t.mu.Lock()
			t.runner = runner
			t.builtBin = bin
			t.mu.Unlock()
		}
	}
	if runner != nil {
		runner.Apply(p, ns)
	}
}

// syncAsync schedules an immediate background sync, coalescing repeated calls from the tray.
func (t *tunnelCtl) syncAsync(fetch func() ([]nics.Nic, error)) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	if t.syncRunning {
		t.syncPending = true
		t.mu.Unlock()
		return
	}
	t.syncRunning = true
	t.mu.Unlock()

	go func() {
		for {
			if ns, err := fetch(); err == nil {
				t.sync(ns)
			}
			t.mu.Lock()
			if !t.syncPending || t.closed {
				t.syncRunning = false
				t.syncPending = false
				t.mu.Unlock()
				return
			}
			t.syncPending = false
			t.mu.Unlock()
		}
	}()
}

func (t *tunnelCtl) statuses() []xray.Status {
	t.mu.Lock()
	runner := t.runner
	t.mu.Unlock()
	if runner == nil {
		return nil
	}
	return runner.Statuses()
}

func (t *tunnelCtl) failures() map[string]error {
	t.mu.Lock()
	runner := t.runner
	t.mu.Unlock()
	if runner == nil {
		return nil
	}
	return runner.Failures()
}

func (t *tunnelCtl) binaryStatus() (path string, downloading bool, err error) {
	if t.xrayBin != "" {
		return t.xrayBin, false, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.bin, t.downloading, t.binErr
}

func (t *tunnelCtl) close() {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()

	t.syncMu.Lock()
	defer t.syncMu.Unlock()

	t.mu.Lock()
	runner := t.runner
	t.runner = nil
	t.mu.Unlock()
	if runner != nil {
		runner.Close()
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
