package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// XrayEgress carries an adapter's flows through a local SOCKS5 proxy: an Xray instance whose own
// sockets are bound to that adapter (see internal/xray). The engine only needs the proxy's loopback
// address and credentials, so the proxy can be any SOCKS5 server that speaks username/password.
type XrayEgress struct {
	Addr       string        // "127.0.0.1:port"
	User, Pass string        // required: the proxy listens on loopback, which other users can reach
	Handshake  time.Duration // SOCKS5 handshake limit, default 10 s (it includes the tunnel's own connect)

	// DNS, if set, is the resolver (an IP address) that every DNS query through this tunnel goes
	// to. Apps ask the router's private address, which means nothing to the tunnel's far end, and a
	// query sent anywhere else would also leave the tunnel's privacy behind. Only port 53 is touched.
	DNS string

	// Up, if set, reports whether the instance is running. A dial while it is down fails at once as
	// an adapter failure, so flows move to the other adapters instead of waiting on a dead port.
	Up func() bool
}

// tunnelProbeTimeout is the probe limit through a tunnel: its handshake with a far server takes
// several round trips, which the 2 s of a plain connect probe does not allow for.
const tunnelProbeTimeout = 8 * time.Second

func (x *XrayEgress) handshakeLimit() time.Duration {
	if x.Handshake > 0 {
		return x.Handshake
	}
	return 10 * time.Second
}

func (x *XrayEgress) DialTCP(ctx context.Context, sl *Slot, f Family, host string, port int, o DialOpts) (*net.TCPConn, error) {
	if x.Up != nil && !x.Up() {
		return nil, &EgressError{Err: errors.New("the tunnel is not running"), Rep: repNetUnreachable, Retry: true, LinkDown: true}
	}
	if port == 53 && x.DNS != "" {
		host = x.DNS
	}
	limit := x.handshakeLimit()
	if o.Timeout > 0 && o.Timeout > limit {
		limit = o.Timeout // never shorter than what the caller allows for a connect
	}
	d := net.Dialer{Timeout: 2 * time.Second} // the proxy is on this machine
	c, err := d.DialContext(ctx, "tcp4", x.Addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		return nil, &EgressError{Err: fmt.Errorf("local proxy: %w", err), Rep: repNetUnreachable, Retry: true, LinkDown: true}
	}
	tc := c.(*net.TCPConn)

	// The handshake is bounded by the limit and by the caller's context.
	deadline := time.Now().Add(limit)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	tc.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { tc.SetDeadline(time.Unix(1, 0)) })
	err = socks5Connect(tc, x.User, x.Pass, host, port)
	if !stop() && err == nil {
		err = ctx.Err() // cancelled between the reply and now
	}
	if err != nil {
		tc.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	tc.SetDeadline(time.Time{})
	return tc, nil
}

// socks5Auth does the SOCKS5 greeting and username/password authentication on c. Failures are
// *EgressError, classified for failover: a broken handshake with the local proxy means it is dead or
// wrongly set up.
func socks5Auth(c net.Conn, user, pass string) error {
	fail := func(err error) error {
		return &EgressError{Err: fmt.Errorf("local proxy: %w", err), Rep: repFailure, Retry: true, LinkDown: true}
	}
	if len(user) == 0 || len(user) > 255 || len(pass) == 0 || len(pass) > 255 {
		return &EgressError{Err: errors.New("local proxy credentials are missing or too long"), Rep: repFailure}
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		return fail(err)
	}
	var m [2]byte
	if _, err := io.ReadFull(c, m[:]); err != nil {
		return fail(err)
	}
	if m[0] != 0x05 || m[1] != 0x02 {
		return fail(errors.New("it does not offer username/password authentication"))
	}
	auth := append([]byte{0x01, byte(len(user))}, user...)
	auth = append(append(auth, byte(len(pass))), pass...)
	if _, err := c.Write(auth); err != nil {
		return fail(err)
	}
	var a [2]byte
	if _, err := io.ReadFull(c, a[:]); err != nil {
		return fail(err)
	}
	if a[1] != 0x00 {
		return fail(errors.New("authentication was refused"))
	}
	return nil
}

// socks5Request sends one request (CONNECT 0x01 or UDP ASSOCIATE 0x03) after socks5Auth and returns
// the address the proxy bound for it.
func socks5Request(c net.Conn, cmd byte, host string, port int) (bndIP net.IP, bndPort int, err error) {
	fail := func(err error) error {
		return &EgressError{Err: fmt.Errorf("local proxy: %w", err), Rep: repFailure, Retry: true, LinkDown: true}
	}
	req := []byte{0x05, cmd, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(append(req, 0x01), v4...)
		} else {
			req = append(append(req, 0x04), ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, 0, &EgressError{Err: errors.New("host name is empty or too long"), Rep: repAtypUnsupported}
		}
		req = append(append(req, 0x03, byte(len(host))), host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return nil, 0, fail(err)
	}

	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return nil, 0, replyReadError(err)
	}
	if h[0] != 0x05 {
		return nil, 0, fail(errors.New("it is not a SOCKS5 server"))
	}
	if h[1] != 0x00 {
		return nil, 0, socksReplyError(h[1])
	}
	var addr []byte
	switch h[3] {
	case 0x01:
		addr = make([]byte, 4)
	case 0x04:
		addr = make([]byte, 16)
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return nil, 0, fail(err)
		}
		addr = make([]byte, l[0])
	default:
		return nil, 0, fail(errors.New("unknown address type in the reply"))
	}
	if _, err := io.ReadFull(c, addr); err != nil {
		return nil, 0, fail(err)
	}
	var pt [2]byte
	if _, err := io.ReadFull(c, pt[:]); err != nil {
		return nil, 0, fail(err)
	}
	if h[3] != 0x03 {
		bndIP = net.IP(addr)
	}
	return bndIP, int(pt[0])<<8 | int(pt[1]), nil
}

// socks5Connect authenticates and asks for a CONNECT to host:port.
func socks5Connect(c net.Conn, user, pass, host string, port int) error {
	if err := socks5Auth(c, user, pass); err != nil {
		return err
	}
	_, _, err := socks5Request(c, 0x01, host, port)
	return err
}

// replyReadError: the proxy accepted the CONNECT but never answered. Through a tunnel that is
// the far side being slow or the tunnel being stuck, which another adapter may do better at.
func replyReadError(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &EgressError{Err: errors.New("the tunnel did not answer in time"), Rep: repHostUnreachable, Retry: true}
	}
	return &EgressError{Err: fmt.Errorf("local proxy: %w", err), Rep: repFailure, Retry: true, LinkDown: true}
}

// socksReplyError maps a SOCKS5 reply code from the proxy to a failover decision. Xray reports most
// outbound failures as plain "general failure" (1), which covers both "the tunnel's server is not
// reachable over this adapter" and "the destination refused", so that one is worth a try on
// another adapter, while an explicit refusal or ruleset block is final.
func socksReplyError(rep byte) error {
	e := &EgressError{Rep: rep, Err: fmt.Errorf("the tunnel refused the connection (SOCKS5 reply %d)", rep)}
	switch rep {
	case 0x01, 0x03, 0x04, 0x06: // general failure, network/host unreachable, TTL expired
		e.Retry = true
	}
	return e
}

// ProbeTunnel dials host:port through the tunnel and closes at once: the end-to-end check that a
// tunnel works, which a plain connect to the adapter's own gateway cannot show.
func ProbeTunnel(ctx context.Context, x *XrayEgress, host string, port int) error {
	c, err := x.DialTCP(ctx, nil, Fam4, host, port, DialOpts{Timeout: tunnelProbeTimeout})
	if err != nil {
		return err
	}
	return c.Close()
}
