package engine

import (
	"context"
	"net"
	"sync/atomic"
)

// PoolEgress spreads an adapter's flows over several egresses, for example several Xray instances
// on the same adapter (useful where a network throttles each connection). Members are tried in
// turn; one that is down is skipped, so the adapter only fails when every member does.
type PoolEgress struct {
	members []Egress
	next    atomic.Uint32
}

func NewPoolEgress(members ...Egress) *PoolEgress { return &PoolEgress{members: members} }

func (p *PoolEgress) DialTCP(ctx context.Context, sl *Slot, f Family, host string, port int, o DialOpts) (*net.TCPConn, error) {
	n := uint32(len(p.members))
	start := p.next.Add(1) - 1
	var last error
	for i := uint32(0); i < n; i++ {
		c, err := p.members[(start+i)%n].DialTCP(ctx, sl, f, host, port, o)
		if err == nil {
			return c, nil
		}
		last = err
		// Only a broken member is worth skipping past. A refusal from the far end would be the
		// same on every member, and a cancelled dial is over.
		if ee, ok := err.(*EgressError); !ok || !ee.LinkDown || ctx.Err() != nil {
			return nil, err
		}
	}
	return nil, last
}

func (p *PoolEgress) ListenUDP(ctx context.Context, sl *Slot, f Family) (net.PacketConn, error) {
	n := uint32(len(p.members))
	start := p.next.Add(1) - 1
	var last error
	for i := uint32(0); i < n; i++ {
		pc, err := p.members[(start+i)%n].ListenUDP(ctx, sl, f)
		if err == nil {
			return pc, nil
		}
		last = err
		if ee, ok := err.(*EgressError); !ok || !ee.LinkDown || ctx.Err() != nil {
			return nil, err
		}
	}
	return nil, last
}

// FailEgress is the egress of an adapter that is meant to be tunnelled but whose tunnel cannot run
// (a profile that needs a pinned certificate, a missing binary). It fails every flow as an adapter
// failure, so nothing is sent outside the tunnel by accident: tunnelling fails closed.
type FailEgress struct{ Err error }

func (f FailEgress) fail() error {
	return &EgressError{Err: f.Err, Rep: repNetUnreachable, Retry: true, LinkDown: true}
}

func (f FailEgress) DialTCP(context.Context, *Slot, Family, string, int, DialOpts) (*net.TCPConn, error) {
	return nil, f.fail()
}

func (f FailEgress) ListenUDP(context.Context, *Slot, Family) (net.PacketConn, error) {
	return nil, f.fail()
}
