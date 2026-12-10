package xray

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// State is what an instance is doing.
type State string

const (
	StateStarting State = "starting"
	StateUp       State = "up"
	StateBackoff  State = "backoff" // it stopped; a restart is scheduled
	StateFailed   State = "failed"  // it cannot run (bad config, missing binary); not retried
	StateStopped  State = "stopped"
)

// Spec describes one instance: one Xray process whose outbound is bound to one adapter. Several
// Specs can run at once, for different adapters or several for the same adapter.
type Spec struct {
	Key         string // unique, e.g. "Wi-Fi#0"
	Adapter     string // for display
	Profile     Profile
	Interface   string // see Options
	SendThrough string
	ServerAddr  string // see Options
}

// Status is a snapshot of an instance for `net-merge status` and the tray.
type Status struct {
	Key, Adapter, Profile string
	State                 State
	Restarts              int
	LastError             string
	Addr                  string // the local SOCKS5 address, "127.0.0.1:port"
	PID                   int
	Since                 time.Time // when State last changed
}

// Manager runs and supervises Xray instances. Xray runs as a separate process: a crash cannot take
// net-merge down, the version is the user's to pin, and `xray run -test` can vet every config.
type Manager struct {
	Binary string // path to xray
	// Logf receives instance output, with the profile's id and the proxy password removed.
	Logf func(format string, args ...any)

	// ReadyTimeout is how long a started process has to begin listening (default 10 s).
	ReadyTimeout time.Duration
	// Backoff is the first restart delay (default 1 s); it doubles up to one minute.
	Backoff time.Duration

	mu   sync.Mutex
	inst map[string]*Instance
}

// Instance is one supervised Xray process.
type Instance struct {
	m    *Manager
	spec Spec

	// Addr, User and Pass are the loopback SOCKS5 endpoint to give to engine.XrayEgress. They stay
	// the same across restarts.
	Addr, User, Pass string
	port             int

	cancel context.CancelFunc
	done   chan struct{}

	mu        sync.Mutex
	state     State
	since     time.Time
	restarts  int
	lastErr   string
	pid       int
	legacy    bool // the older "vnext" config shape, chosen once if the flat one is refused
	validated bool
	tail      []string
	redact    *strings.Replacer
}

func (m *Manager) logf(format string, args ...any) {
	if m.Logf != nil {
		m.Logf(format, args...)
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// loopbackPort returns a currently free port on 127.0.0.1.
func loopbackPort() (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// Start validates spec, then runs and supervises an instance for it. Problems that no restart can
// fix (a profile that is not ready, an unbound spec) are returned here, not discovered later.
func (m *Manager) Start(spec Spec) (*Instance, error) {
	if m.Binary == "" {
		return nil, errors.New("no xray binary configured")
	}
	if spec.Key == "" {
		return nil, errors.New("spec has no key")
	}
	port, err := loopbackPort()
	if err != nil {
		return nil, err
	}
	i := &Instance{
		m: m, spec: spec, port: port,
		Addr: fmt.Sprintf("127.0.0.1:%d", port),
		User: "nm-" + randHex(4), Pass: randHex(16),
		done:  make(chan struct{}),
		state: StateStarting, since: time.Now(),
	}
	i.redact = strings.NewReplacer(spec.Profile.UUID, "[id]", i.Pass, "[password]")
	if _, err := i.config(false); err != nil {
		return nil, err
	}

	m.mu.Lock()
	if m.inst == nil {
		m.inst = map[string]*Instance{}
	}
	if _, dup := m.inst[spec.Key]; dup {
		m.mu.Unlock()
		return nil, fmt.Errorf("instance %s is already running", spec.Key)
	}
	m.inst[spec.Key] = i
	m.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	i.cancel = cancel
	go i.run(ctx)
	return i, nil
}

// Get returns the instance with the given key.
func (m *Manager) Get(key string) *Instance {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inst[key]
}

// Stop stops one instance and waits for its process to end.
func (m *Manager) Stop(key string) {
	m.mu.Lock()
	i := m.inst[key]
	delete(m.inst, key)
	m.mu.Unlock()
	if i != nil {
		i.stop()
	}
}

// StopAll stops every instance. Call it on exit; the OS also kills the children if net-merge dies
// without getting there (see setupProc).
func (m *Manager) StopAll() {
	m.mu.Lock()
	all := make([]*Instance, 0, len(m.inst))
	for _, i := range m.inst {
		all = append(all, i)
	}
	m.inst = nil
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, i := range all {
		wg.Add(1)
		go func() { defer wg.Done(); i.stop() }()
	}
	wg.Wait()
}

// Statuses lists every instance.
func (m *Manager) Statuses() []Status {
	m.mu.Lock()
	all := make([]*Instance, 0, len(m.inst))
	for _, i := range m.inst {
		all = append(all, i)
	}
	m.mu.Unlock()
	out := make([]Status, 0, len(all))
	for _, i := range all {
		out = append(out, i.Status())
	}
	return out
}

func (i *Instance) stop() {
	i.cancel()
	select {
	case <-i.done:
	case <-time.After(10 * time.Second):
	}
}

// Up reports whether the process is running and listening. It is what engine.XrayEgress.Up wants.
func (i *Instance) Up() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.state == StateUp
}

// Status is a snapshot.
func (i *Instance) Status() Status {
	i.mu.Lock()
	defer i.mu.Unlock()
	return Status{
		Key: i.spec.Key, Adapter: i.spec.Adapter, Profile: i.spec.Profile.String(),
		State: i.state, Restarts: i.restarts, LastError: i.lastErr, Addr: i.Addr, PID: i.pid, Since: i.since,
	}
}

// Output returns the last lines the process printed, with secrets removed.
func (i *Instance) Output() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]string(nil), i.tail...)
}

func (i *Instance) set(s State, err string, pid int) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.state != s {
		i.since = time.Now()
	}
	i.state, i.pid = s, pid
	if err != "" {
		i.lastErr = err
	}
}

func (i *Instance) config(legacy bool) ([]byte, error) {
	return BuildConfig(i.spec.Profile, Options{
		Interface: i.spec.Interface, SendThrough: i.spec.SendThrough, ServerAddr: i.spec.ServerAddr,
		ListenPort: i.port, User: i.User, Pass: i.Pass, LegacyVNext: legacy,
	})
}

// permanent marks an error that restarting cannot fix.
type permanent struct{ error }

func (i *Instance) run(ctx context.Context) {
	defer close(i.done)
	base := i.m.Backoff
	if base <= 0 {
		base = time.Second
	}
	backoff := base
	for ctx.Err() == nil {
		started := time.Now()
		i.set(StateStarting, "", 0)
		err := i.runOnce(ctx)
		if ctx.Err() != nil {
			break
		}
		var perm permanent
		if errors.As(err, &perm) {
			i.m.logf("xray %s: %v", i.spec.Key, err)
			i.set(StateFailed, err.Error(), 0)
			return
		}
		i.mu.Lock()
		i.restarts++
		i.mu.Unlock()
		i.m.logf("xray %s: %v; restarting in %v", i.spec.Key, err, backoff)
		i.set(StateBackoff, err.Error(), 0)
		if time.Since(started) > 30*time.Second {
			backoff = base // it ran a while: this is a new problem, not a crash loop
		}
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
	i.set(StateStopped, "", 0)
}

// validate asks Xray itself whether it accepts the config.
func (i *Instance) validate(ctx context.Context, cfg []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, i.m.Binary, "run", "-test", "-c", "stdin:")
	cmd.Stdin = bytes.NewReader(cfg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(i.redact.Replace(string(out)))
		if len(msg) > 400 {
			msg = msg[len(msg)-400:]
		}
		return fmt.Errorf("%v: %s", err, msg)
	}
	return nil
}

func (i *Instance) runOnce(ctx context.Context) error {
	if !i.validated {
		cfg, err := i.config(false)
		if err != nil {
			return permanent{err}
		}
		if verr := i.validate(ctx, cfg); verr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Current Xray documents the flat VLESS outbound; some builds only know "vnext".
			lcfg, err := i.config(true)
			if err != nil {
				return permanent{err}
			}
			if lerr := i.validate(ctx, lcfg); lerr != nil {
				return permanent{fmt.Errorf("xray rejected the config: %v", verr)}
			}
			i.legacy = true
		}
		i.validated = true
	}
	cfg, err := i.config(i.legacy)
	if err != nil {
		return permanent{err}
	}

	cmd := exec.Command(i.m.Binary, "run", "-c", "stdin:")
	cmd.Stdin = bytes.NewReader(cfg) // never a file: the config holds the profile's id
	w := &lineWriter{i: i}
	cmd.Stdout, cmd.Stderr = w, w
	setupProc(cmd)
	if err := cmd.Start(); err != nil {
		return permanent{fmt.Errorf("cannot start %s: %v", i.m.Binary, err)}
	}
	afterStart(cmd)
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	kill := func() { cmd.Process.Kill(); <-exited }

	timeout := i.m.ReadyTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for ready := false; !ready; {
		select {
		case err := <-exited:
			return fmt.Errorf("xray exited at startup: %v", err)
		case <-ctx.Done():
			kill()
			return ctx.Err()
		case <-time.After(40 * time.Millisecond):
		}
		if c, err := net.DialTimeout("tcp4", i.Addr, 200*time.Millisecond); err == nil {
			c.Close()
			ready = true
		} else if time.Now().After(deadline) {
			kill()
			return errors.New("xray did not start listening in time")
		}
	}
	i.set(StateUp, "", cmd.Process.Pid)

	select {
	case err := <-exited:
		return fmt.Errorf("xray exited: %v", err)
	case <-ctx.Done():
		kill()
		return ctx.Err()
	}
}

// lineWriter turns process output into log lines with secrets removed.
type lineWriter struct {
	i   *Instance
	mu  sync.Mutex
	buf []byte
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		n := bytes.IndexByte(w.buf, '\n')
		if n < 0 {
			if len(w.buf) > 8192 {
				w.buf = w.buf[:0] // a line this long is not worth keeping
			}
			break
		}
		line := strings.TrimRight(string(w.buf[:n]), "\r")
		w.buf = w.buf[n+1:]
		if line = strings.TrimSpace(w.i.redact.Replace(line)); line != "" {
			w.i.mu.Lock()
			w.i.tail = append(w.i.tail, line)
			if len(w.i.tail) > 30 {
				w.i.tail = w.i.tail[len(w.i.tail)-30:]
			}
			w.i.mu.Unlock()
			w.i.m.logf("xray %s: %s", w.i.spec.Key, line)
		}
	}
	return len(p), nil
}
