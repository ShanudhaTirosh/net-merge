// Package tunnels connects the pieces: it reads profiles, runs one Xray instance per adapter (or
// several), and tells the scheduler to send each adapter's flows through its instances.
package tunnels

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sort"
	"sync"
	"time"

	"net-merge/internal/engine"
	"net-merge/internal/nics"
	"net-merge/internal/state"
	"net-merge/internal/xray"
)

// DefaultResolvers are asked, in order, to resolve a profile's server name through an adapter. A
// network that filters them needs others (Config.Resolvers).
var DefaultResolvers = []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}

// DefaultDNS is where apps' DNS queries go through a tunnel (Config.DNS).
const DefaultDNS = "1.1.1.1"

// Config is what the Runner needs from the outside.
type Config struct {
	Sched  *engine.Scheduler
	Binary string // path to xray
	// BinaryErr says why Binary is empty, for the message shown to the user.
	BinaryErr error
	Logf      func(format string, args ...any)
	Resolvers []string // for server host names, see DefaultResolvers

	// DNS is the resolver (an IP address) that apps' DNS queries are sent to through each tunnel;
	// default "1.1.1.1". Apps ask the router's private address, which the tunnel's far end cannot use.
	DNS string

	// Backoff and ReadyTimeout are passed to the xray.Manager (zero = its defaults).
	Backoff, ReadyTimeout time.Duration
}

// Runner keeps the running instances in line with the profiles and the adapters present.
type Runner struct {
	cfg Config
	mgr *xray.Manager

	mu      sync.Mutex
	running map[string]*adapterRun // adapter name -> what runs for it
}

type adapterRun struct {
	profile   xray.Profile
	instances int
	keys      []string
	failed    error // set when the tunnel could not be started; the adapter then fails closed
	// retryAt is when a failure that may pass (the network was down, a lookup failed) is tried again.
	// Zero for a failure that only a change of profile can fix.
	retryAt time.Time
}

// retryAfter is how long a transient failure waits before the next attempt.
var retryAfter = 15 * time.Second

func New(cfg Config) *Runner {
	if len(cfg.Resolvers) == 0 {
		cfg.Resolvers = DefaultResolvers
	}
	if cfg.DNS == "" {
		cfg.DNS = DefaultDNS
	}
	return &Runner{
		cfg:     cfg,
		mgr:     &xray.Manager{Binary: cfg.Binary, Logf: cfg.Logf, Backoff: cfg.Backoff, ReadyTimeout: cfg.ReadyTimeout},
		running: map[string]*adapterRun{},
	}
}

func (r *Runner) logf(format string, args ...any) {
	if r.cfg.Logf != nil {
		r.cfg.Logf(format, args...)
	}
}

// Apply makes what runs match p for the adapters in ns. It is safe to call repeatedly (on every
// re-scan): an adapter whose profile and instance count are unchanged is left alone, a new adapter
// gets its instances, a vanished or no-longer-tunnelled one loses them.
//
// An adapter that should be tunnelled but whose tunnel cannot be started gets an egress that fails
// every flow: it never silently falls back to going out directly.
func (r *Runner) Apply(p state.Profiles, ns []nics.Nic) {
	r.mu.Lock()
	defer r.mu.Unlock()

	present := map[string]nics.Nic{}
	for _, n := range ns {
		present[n.Name] = n
	}
	// Stop what is no longer wanted or has changed.
	now := time.Now()
	for name, run := range r.running {
		pr, count, want := p.For(name)
		_, here := present[name]
		unchanged := here && want && count == run.instances && reflect.DeepEqual(pr, run.profile)
		if unchanged && (run.failed == nil || run.retryAt.IsZero() || now.Before(run.retryAt)) {
			continue
		}
		r.stopLocked(name, run)
	}
	// Start what is wanted and not running.
	names := make([]string, 0, len(present))
	for name := range present {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, ok := r.running[name]; ok {
			continue
		}
		pr, count, want := p.For(name)
		if !want {
			continue
		}
		r.startLocked(present[name], pr, count)
	}
}

func (r *Runner) stopLocked(name string, run *adapterRun) {
	for _, k := range run.keys {
		r.mgr.Stop(k)
	}
	r.cfg.Sched.SetEgress(name, nil)
	delete(r.running, name)
	r.logf("tunnel for %s stopped", name)
}

func (r *Runner) startLocked(n nics.Nic, pr xray.Profile, count int) {
	run := &adapterRun{profile: pr, instances: count}
	r.running[n.Name] = run

	fail := func(err error, transient bool) {
		run.failed = err
		if transient {
			run.retryAt = time.Now().Add(retryAfter)
		}
		r.cfg.Sched.SetEgress(n.Name, engine.FailEgress{Err: err})
		r.logf("tunnel for %s cannot start (the adapter carries nothing until fixed): %v", n.Name, err)
	}
	if err := pr.Ready(); err != nil {
		fail(err, false) // needs the user (for example to pin a certificate)
		return
	}
	if r.cfg.Binary == "" {
		why := r.cfg.BinaryErr
		if why == nil {
			why = errors.New("no xray binary configured")
		}
		fail(fmt.Errorf("xray is not available: %w", why), true)
		return
	}
	// Xray must not resolve the server name itself: its DNS query would go into the TUN and, in
	// tunnel mode, wait for the very tunnel it is about to open. Resolve it here, through this adapter.
	addr, err := r.resolve(n, pr.Server)
	if err != nil {
		fail(fmt.Errorf("resolving %s through %s: %w", pr.Server, n.Name, err), true)
		return
	}

	var members []engine.Egress
	for k := 0; k < count; k++ {
		key := fmt.Sprintf("%s#%d", n.Name, k)
		inst, err := r.mgr.Start(xray.Spec{Key: key, Adapter: n.Name, Profile: pr, Interface: n.Name, ServerAddr: addr})
		if err != nil {
			for _, k := range run.keys {
				r.mgr.Stop(k)
			}
			run.keys = nil
			fail(err, false)
			return
		}
		run.keys = append(run.keys, key)
		members = append(members, &engine.XrayEgress{Addr: inst.Addr, User: inst.User, Pass: inst.Pass, Up: inst.Up, DNS: r.cfg.DNS})
	}
	var eg engine.Egress = members[0]
	if len(members) > 1 {
		eg = engine.NewPoolEgress(members...)
	}
	r.cfg.Sched.SetEgress(n.Name, eg)
	r.logf("tunnel for %s: %d instance(s) of %s", n.Name, count, pr)
}

// resolve returns an address for host, using the adapter's own connection for the lookup.
func (r *Runner) resolve(n nics.Nic, host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return host, nil
	}
	var lastErr error
	for _, server := range r.cfg.Resolvers {
		res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{
				LocalAddr: &net.UDPAddr{IP: n.IP},
				Control:   nics.ForceEgress(n.Index, false),
				Timeout:   3 * time.Second,
			}
			return d.DialContext(ctx, "udp4", server)
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ips, err := res.LookupIP(ctx, "ip4", host)
		cancel()
		if err == nil && len(ips) > 0 {
			return ips[0].String(), nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no address")
	}
	return "", lastErr
}

// Statuses lists every instance, for `net-merge status` and the tray.
func (r *Runner) Statuses() []xray.Status {
	s := r.mgr.Statuses()
	sort.Slice(s, func(i, j int) bool { return s[i].Key < s[j].Key })
	return s
}

// Failures lists adapters that are meant to be tunnelled but cannot be, and why.
func (r *Runner) Failures() map[string]error {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]error{}
	for name, run := range r.running {
		if run.failed != nil {
			out[name] = run.failed
		}
	}
	return out
}

// Close stops every instance and puts the adapters back to direct egress.
func (r *Runner) Close() {
	r.mu.Lock()
	for name, run := range r.running {
		r.stopLocked(name, run)
	}
	r.mu.Unlock()
	r.mgr.StopAll()
}
