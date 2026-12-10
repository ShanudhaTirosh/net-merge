package engine

import (
	"context"
	"errors"
	"net"
	"strconv"
	"time"

	"net-merge/internal/nics"
)

// Egress is how one adapter (a Slot) reaches the internet. DirectEgress is the original behaviour:
// a socket pinned to the adapter. Other implementations, such as a local Xray instance bound to the
// adapter, carry the flow through a tunnel instead. The scheduler, limits, health tiers and the
// front-ends do not know the difference: they only pick a Slot and call its Egress.
type Egress interface {
	// DialTCP connects to host:port through sl. It returns the *net.TCPConn that carries the
	// flow's bytes (for a tunnel, the connection to the local proxy after its handshake), because
	// the relay half-closes each direction separately and counts bytes on it.
	DialTCP(ctx context.Context, sl *Slot, f Family, host string, port int, o DialOpts) (*net.TCPConn, error)
	// ListenUDP opens the socket that carries one UDP flow through sl.
	ListenUDP(ctx context.Context, sl *Slot, f Family) (net.PacketConn, error)
}

// DialOpts are the per-dial settings the Balancer owns.
type DialOpts struct {
	Timeout   time.Duration
	KeepAlive time.Duration
}

// EgressError lets an Egress say how a failed dial is treated. Plain network errors are classified
// from their error codes (see classify); a tunnel has its own failures, such as "the local proxy
// is not running" (the adapter is out: LinkDown) or "the remote host refused" (no other adapter
// will do better: no Retry).
type EgressError struct {
	Err      error
	Rep      byte // the SOCKS5 reply code the front-end answers with
	Retry    bool // worth trying another adapter
	LinkDown bool // this adapter's egress is broken: sideline it
}

func (e *EgressError) Error() string { return e.Err.Error() }
func (e *EgressError) Unwrap() error { return e.Err }

// DirectEgress dials from a socket bound to the adapter's source address and forced out of its
// interface, so the flow can never loop back into the TUN.
type DirectEgress struct{}

func (DirectEgress) DialTCP(ctx context.Context, sl *Slot, f Family, host string, port int, o DialOpts) (*net.TCPConn, error) {
	network := "tcp4"
	if f == Fam6 {
		network = "tcp6"
	}
	d := net.Dialer{
		LocalAddr: &net.TCPAddr{IP: sl.ip(f)},            // binding the source IP pins the flow to this NIC
		Control:   nics.ForceEgress(sl.Index, f == Fam6), // and this forces egress even if the TUN's routes match
		Timeout:   o.Timeout,
		KeepAlive: o.KeepAlive,
	}
	conn, err := d.DialContext(ctx, network, net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		return nil, errors.New("dial did not return a TCP connection")
	}
	return tc, nil
}

func (DirectEgress) ListenUDP(ctx context.Context, sl *Slot, f Family) (net.PacketConn, error) {
	network := "udp4"
	if f == Fam6 {
		network = "udp6"
	}
	lc := net.ListenConfig{Control: nics.ForceEgress(sl.Index, f == Fam6)}
	return lc.ListenPacket(ctx, network, net.JoinHostPort(sl.ip(f).String(), "0"))
}

// egressBox lets a Slot hold an interface value in an atomic pointer.
type egressBox struct{ e Egress }

var direct Egress = DirectEgress{}

// Egress is how this adapter's flows leave. DirectEgress unless SetEgress said otherwise.
func (sl *Slot) Egress() Egress {
	if b := sl.egress.Load(); b != nil {
		return b.e
	}
	return direct
}

// SetEgress sets how the adapter called name sends its flows; nil goes back to DirectEgress. It is
// remembered by name, so an adapter that is unplugged and comes back keeps it (like SetLimit).
func (s *Scheduler) SetEgress(name string, e Egress) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.egress == nil {
		s.egress = map[string]Egress{}
	}
	if e == nil {
		delete(s.egress, name)
	} else {
		s.egress[name] = e
	}
	for _, sl := range s.slots {
		if sl.key == name {
			s.applyEgress(sl)
		}
	}
}

// applyEgress points sl at what was set for it. The caller holds s.mu.
func (s *Scheduler) applyEgress(sl *Slot) {
	if e := s.egress[sl.key]; e != nil {
		sl.egress.Store(&egressBox{e})
	} else {
		sl.egress.Store(nil)
	}
}

// EgressOf returns how the adapter called name sends its flows, or nil if there is no such adapter.
func (s *Scheduler) EgressOf(name string) Egress {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sl := range s.slots {
		if sl.key == name {
			return sl.Egress()
		}
	}
	return nil
}
