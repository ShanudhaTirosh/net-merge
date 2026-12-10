package engine

import (
	"context"
	"errors"
	"net"
	"net-merge/internal/nics"
	"sync"
	"testing"
	"time"
)

// fakeEgress records which adapter each dial came through and can be told to fail.
type fakeEgress struct {
	mu    sync.Mutex
	dials []string
	err   error
	inner Egress
}

func (f *fakeEgress) DialTCP(ctx context.Context, sl *Slot, fam Family, host string, port int, o DialOpts) (*net.TCPConn, error) {
	f.mu.Lock()
	f.dials = append(f.dials, sl.Name)
	err := f.err
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return f.inner.DialTCP(ctx, sl, fam, host, port, o)
}

func (f *fakeEgress) ListenUDP(ctx context.Context, sl *Slot, fam Family) (net.PacketConn, error) {
	return nil, errors.New("fake: no udp")
}

func (f *fakeEgress) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.dials) }

func TestDefaultEgressIsDirect(t *testing.T) {
	s := NewScheduler([]nics.Nic{nic("a", "127.0.0.2", 1)})
	if _, ok := s.Acquire(nil).Egress().(DirectEgress); !ok {
		t.Fatalf("an adapter without SetEgress must use DirectEgress")
	}
}

func TestSetEgressSurvivesUnplug(t *testing.T) {
	s := NewScheduler([]nics.Nic{nic("a", "127.0.0.2", 1), nic("b", "127.0.0.3", 1)})
	fe := &fakeEgress{inner: DirectEgress{}}
	s.SetEgress("a", fe)
	// "a" is unplugged, then plugged back in: a new Slot must pick the egress up again.
	s.Update([]nics.Nic{nic("b", "127.0.0.3", 1)})
	s.Update([]nics.Nic{nic("a", "127.0.0.2", 1), nic("b", "127.0.0.3", 1)})
	got := map[string]Egress{}
	s.mu.Lock()
	for _, sl := range s.slots {
		got[sl.Name] = sl.Egress()
	}
	s.mu.Unlock()
	if got["a"] != Egress(fe) {
		t.Errorf("adapter a lost its egress after being unplugged: %T", got["a"])
	}
	if _, ok := got["b"].(DirectEgress); !ok {
		t.Errorf("adapter b should stay direct: %T", got["b"])
	}
	s.SetEgress("a", nil)
	s.mu.Lock()
	for _, sl := range s.slots {
		if sl.Name == "a" {
			if _, ok := sl.Egress().(DirectEgress); !ok {
				t.Errorf("SetEgress(nil) must go back to DirectEgress")
			}
		}
	}
	s.mu.Unlock()
}

// Flows must go through the adapter's own egress, and the byte path must still work.
func TestBalancerDialsThroughSlotEgress(t *testing.T) {
	needLoopbackAliases(t)
	port := startTarget(t)
	s := NewScheduler([]nics.Nic{nic("a", "127.0.0.2", 1)})
	fe := &fakeEgress{inner: DirectEgress{}}
	s.SetEgress("a", fe)
	b := NewBalancer(s)
	b.ConnectTimeout = 2 * time.Second
	c, sl, _, err := b.DialTCP(context.Background(), "127.0.0.1", port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	defer s.Release(sl)
	if fe.count() != 1 {
		t.Fatalf("egress was dialed %d times, want 1", fe.count())
	}
}

// A tunnel that says LinkDown must be sidelined and the flow must move to the next adapter.
func TestEgressLinkDownFailsOver(t *testing.T) {
	needLoopbackAliases(t)
	port := startTarget(t)
	s := NewScheduler([]nics.Nic{nic("a", "127.0.0.2", 1), nic("b", "127.0.0.3", 1)})
	bad := &fakeEgress{err: &EgressError{Err: errors.New("local proxy is not running"), Rep: repFailure, Retry: true, LinkDown: true}}
	s.SetEgress("a", bad)
	b := NewBalancer(s)
	b.ConnectTimeout = 2 * time.Second
	for i := 0; i < 8; i++ {
		c, sl, _, err := b.DialTCP(context.Background(), "127.0.0.1", port)
		if err != nil {
			t.Fatalf("dial %d: %v (adapter b is healthy, the flow must fail over)", i, err)
		}
		if sl.Name != "b" {
			t.Fatalf("dial %d went to %s", i, sl.Name)
		}
		c.Close()
		s.Release(sl)
	}
	// After the first failure the adapter is in cooldown, so it is not retried 8 times.
	if n := bad.count(); n != 1 {
		t.Errorf("failing egress was dialed %d times, want 1 (then sidelined)", n)
	}
}

// A refusal from the far end (no Retry) must not be retried on the other adapter.
func TestEgressRefusalIsNotRetried(t *testing.T) {
	s := NewScheduler([]nics.Nic{nic("a", "127.0.0.2", 1), nic("b", "127.0.0.3", 1)})
	e := &fakeEgress{err: &EgressError{Err: errors.New("refused"), Rep: repRefused}}
	s.SetEgress("a", e)
	s.SetEgress("b", e)
	b := NewBalancer(s)
	_, _, _, err := b.DialTCP(context.Background(), "192.0.2.1", 1)
	var de *dialError
	if !errors.As(err, &de) || de.rep != repRefused {
		t.Fatalf("want a refused dialError, got %v", err)
	}
	if e.count() != 1 {
		t.Errorf("a refusal was retried: %d dials", e.count())
	}
}

// A dial that fails slowly (several adapters, each taking its time) can outlast the client's
// handshake deadline. The client must still get the proxy's error code, not a dropped connection.
func TestSocksErrorReplySurvivesSlowFailingDial(t *testing.T) {
	old := socksHandshakeTimeout
	socksHandshakeTimeout = 150 * time.Millisecond
	defer func() { socksHandshakeTimeout = old }()

	s := NewScheduler([]nics.Nic{nic("a", "127.0.0.2", 1)})
	s.SetEgress("a", slowFail{wait: 500 * time.Millisecond, err: &EgressError{Err: errors.New("no route"), Rep: repHostUnreachable}})
	b := NewBalancer(s)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go ServeSocks5(ln, b)

	c := socksConnect(t, ln.Addr().String(), 80)
	if c.rep != repHostUnreachable {
		t.Fatalf("reply code %d, want %d", c.rep, repHostUnreachable)
	}
}

type slowFail struct {
	wait time.Duration
	err  error
}

func (f slowFail) DialTCP(ctx context.Context, sl *Slot, fam Family, host string, port int, o DialOpts) (*net.TCPConn, error) {
	select {
	case <-time.After(f.wait):
	case <-ctx.Done():
	}
	return nil, f.err
}
func (f slowFail) ListenUDP(context.Context, *Slot, Family) (net.PacketConn, error) {
	return nil, f.err
}

func TestPoolSkipsBrokenMembers(t *testing.T) {
	needLoopbackAliases(t)
	port := startTarget(t)
	down := &fakeEgress{err: &EgressError{Err: errors.New("instance down"), Retry: true, LinkDown: true}}
	up := &fakeEgress{inner: DirectEgress{}}
	pool := NewPoolEgress(down, up)
	sl := xslot()
	sl.addr.Store(normAddr(nic("a", "127.0.0.2", 1)))
	sl.Index = 0
	for i := 0; i < 6; i++ {
		c, err := pool.DialTCP(context.Background(), sl, Fam4, "127.0.0.1", port, DialOpts{Timeout: time.Second})
		if err != nil {
			t.Fatalf("dial %d: one healthy member is enough: %v", i, err)
		}
		c.Close()
	}
	if up.count() != 6 {
		t.Errorf("healthy member served %d of 6", up.count())
	}
	if down.count() == 0 {
		t.Error("the broken member should have been tried (round robin) and skipped")
	}
	// All members broken: the error comes through as an adapter failure.
	_, err := NewPoolEgress(down, down).DialTCP(context.Background(), sl, Fam4, "127.0.0.1", port, DialOpts{})
	var ee *EgressError
	if !errors.As(err, &ee) || !ee.LinkDown {
		t.Errorf("all down: %v", err)
	}
	// A refusal from the far end is final and not retried on the other members.
	refuse := &fakeEgress{err: &EgressError{Err: errors.New("refused"), Rep: repRefused}}
	other := &fakeEgress{inner: DirectEgress{}}
	if _, err := NewPoolEgress(refuse, other).DialTCP(context.Background(), sl, Fam4, "127.0.0.1", port, DialOpts{}); err == nil {
		t.Error("a refusal must not be hidden by trying another member")
	}
	if other.count() != 0 {
		t.Error("the other member was dialed after a refusal")
	}
}

// A tunnelled adapter whose tunnel cannot run must carry nothing, and must not fall back to a
// direct connection.
func TestFailEgressFailsClosed(t *testing.T) {
	needLoopbackAliases(t)
	port := startTarget(t)
	s := NewScheduler([]nics.Nic{nic("a", "127.0.0.2", 1)})
	s.SetEgress("a", FailEgress{Err: errors.New("profile needs a pinned certificate")})
	b := NewBalancer(s)
	b.ConnectTimeout = time.Second
	if c, _, _, err := b.DialTCP(context.Background(), "127.0.0.1", port); err == nil {
		c.Close()
		t.Fatal("a flow went out although the adapter's tunnel cannot run")
	}
	if pc, err := b.ListenUDP(context.Background(), Fam4, 0); err == nil {
		pc.Close()
		t.Fatal("UDP went out although the adapter's tunnel cannot run")
	}
}
