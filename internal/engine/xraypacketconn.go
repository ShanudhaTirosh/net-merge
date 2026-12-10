package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ListenUDP opens a SOCKS5 UDP association with the local proxy. Datagrams to any destination are
// then relayed through the tunnel (Xray carries them as XUDP), so DNS, QUIC and games work in
// tunnel mode too.
func (x *XrayEgress) ListenUDP(ctx context.Context, sl *Slot, f Family) (net.PacketConn, error) {
	if x.Up != nil && !x.Up() {
		return nil, &EgressError{Err: errors.New("the tunnel is not running"), Rep: repNetUnreachable, Retry: true, LinkDown: true}
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "tcp4", x.Addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		return nil, &EgressError{Err: fmt.Errorf("local proxy: %w", err), Rep: repNetUnreachable, Retry: true, LinkDown: true}
	}
	ctrl := c.(*net.TCPConn)
	ctrl.SetDeadline(time.Now().Add(x.handshakeLimit()))
	stop := context.AfterFunc(ctx, func() { ctrl.SetDeadline(time.Unix(1, 0)) })
	var bndIP net.IP
	var bndPort int
	err = socks5Auth(ctrl, x.User, x.Pass)
	if err == nil {
		bndIP, bndPort, err = socks5Request(ctrl, 0x03, "0.0.0.0", 0)
	}
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	ctrl.SetDeadline(time.Time{})

	// The proxy may report 0.0.0.0: that means "the address you reached me on".
	if bndIP == nil || bndIP.IsUnspecified() {
		host, _, _ := net.SplitHostPort(x.Addr)
		bndIP = net.ParseIP(host)
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	pc := &socksPacketConn{ctrl: ctrl, udp: udp, relay: &net.UDPAddr{IP: bndIP, Port: bndPort}}
	if ip := net.ParseIP(x.DNS); ip != nil {
		pc.dns = &net.UDPAddr{IP: ip, Port: 53}
	}
	go pc.watch()
	return pc, nil
}

var udpBufPool = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}

// socksPacketConn is one SOCKS5 UDP association. The association lives as long as its TCP control
// connection: if the proxy dies, that closes and so does this.
type socksPacketConn struct {
	ctrl  *net.TCPConn
	udp   *net.UDPConn
	relay *net.UDPAddr
	once  sync.Once

	// dns, if set, is where port-53 datagrams are sent instead of their destination (see
	// XrayEgress.DNS); orig remembers what the app asked for, so the reply can be shown as coming
	// from there. The app, and the NAT in front of it, expect the answer from the address it queried.
	dns  *net.UDPAddr
	orig atomic.Pointer[net.UDPAddr]
}

// watch closes the association when the control connection ends.
func (c *socksPacketConn) watch() {
	io.Copy(io.Discard, c.ctrl)
	c.Close()
}

func (c *socksPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		var err error
		if ua, err = net.ResolveUDPAddr("udp", addr.String()); err != nil {
			return 0, err
		}
	}
	if c.dns != nil && ua.Port == 53 {
		c.orig.Store(ua)
		ua = c.dns
	}
	buf := make([]byte, 0, 22+len(p))
	buf = append(buf, 0, 0, 0) // RSV, FRAG
	if v4 := ua.IP.To4(); v4 != nil {
		buf = append(append(buf, 0x01), v4...)
	} else {
		buf = append(append(buf, 0x04), ua.IP.To16()...)
	}
	buf = append(buf, byte(ua.Port>>8), byte(ua.Port))
	buf = append(buf, p...)
	if _, err := c.udp.WriteToUDP(buf, c.relay); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socksPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bp)
	buf := *bp
	for {
		n, from, err := c.udp.ReadFromUDP(buf)
		if err != nil {
			return 0, nil, err
		}
		if !from.IP.Equal(c.relay.IP) || from.Port != c.relay.Port {
			continue // not from the proxy: some other local process
		}
		if n < 10 || buf[2] != 0 { // too short, or fragmented (not supported)
			continue
		}
		var ip net.IP
		var off int
		switch buf[3] {
		case 0x01:
			ip, off = net.IP(append([]byte(nil), buf[4:8]...)), 8
		case 0x04:
			if n < 22 {
				continue
			}
			ip, off = net.IP(append([]byte(nil), buf[4:20]...)), 20
		default:
			continue // a host name as the source: the proxy does not send these
		}
		port := int(buf[off])<<8 | int(buf[off+1])
		src := &net.UDPAddr{IP: ip, Port: port}
		if o := c.orig.Load(); o != nil && c.dns != nil && src.Port == 53 && src.IP.Equal(c.dns.IP) {
			src = o
		}
		return copy(p, buf[off+2:n]), src, nil
	}
}

func (c *socksPacketConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.udp.Close()
		c.ctrl.Close()
	})
	return err
}

func (c *socksPacketConn) LocalAddr() net.Addr                { return c.udp.LocalAddr() }
func (c *socksPacketConn) SetDeadline(t time.Time) error      { return c.udp.SetDeadline(t) }
func (c *socksPacketConn) SetReadDeadline(t time.Time) error  { return c.udp.SetReadDeadline(t) }
func (c *socksPacketConn) SetWriteDeadline(t time.Time) error { return c.udp.SetWriteDeadline(t) }
