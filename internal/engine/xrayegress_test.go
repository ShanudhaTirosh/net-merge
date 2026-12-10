package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"net-merge/internal/nics"
)

// fakeProxy is a SOCKS5 server with username/password auth that stands in for an Xray instance.
type fakeProxy struct {
	ln         net.Listener
	user       string
	pass       string
	rep        byte          // reply code for CONNECT (0 = connect to the target for real)
	delay      time.Duration // wait before answering CONNECT
	accepted   atomic.Int64
	lastHost   atomic.Value // string
	lastPort   atomic.Int64
	udpRelays  atomic.Int64
	lastUDPDst atomic.Value // string: where the last relayed datagram was addressed
}

func startFakeProxy(t *testing.T, mod func(*fakeProxy)) *fakeProxy {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProxy{ln: ln, user: "u", pass: "p"}
	if mod != nil {
		mod(p)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.accepted.Add(1)
			go p.serve(c)
		}
	}()
	return p
}

func (p *fakeProxy) addr() string { return p.ln.Addr().String() }

func (p *fakeProxy) serve(c net.Conn) {
	defer c.Close()
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return
	}
	io.CopyN(io.Discard, c, int64(h[1]))
	c.Write([]byte{5, 2})
	var v [2]byte // version, ulen
	if _, err := io.ReadFull(c, v[:]); err != nil {
		return
	}
	u := make([]byte, v[1])
	io.ReadFull(c, u)
	var pl [1]byte
	io.ReadFull(c, pl[:])
	pw := make([]byte, pl[0])
	io.ReadFull(c, pw)
	if string(u) != p.user || string(pw) != p.pass {
		c.Write([]byte{1, 1})
		return
	}
	c.Write([]byte{1, 0})
	var r [4]byte
	if _, err := io.ReadFull(c, r[:]); err != nil {
		return
	}
	var host string
	switch r[3] {
	case 1:
		var a [4]byte
		io.ReadFull(c, a[:])
		host = net.IP(a[:]).String()
	case 3:
		var l [1]byte
		io.ReadFull(c, l[:])
		b := make([]byte, l[0])
		io.ReadFull(c, b)
		host = string(b)
	case 4:
		var a [16]byte
		io.ReadFull(c, a[:])
		host = net.IP(a[:]).String()
	}
	var pt [2]byte
	io.ReadFull(c, pt[:])
	port := int(pt[0])<<8 | int(pt[1])
	p.lastHost.Store(host)
	p.lastPort.Store(int64(port))
	if r[1] == 3 {
		p.serveUDP(c)
		return
	}
	time.Sleep(p.delay)
	if p.rep != 0 {
		c.Write([]byte{5, p.rep, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	go io.Copy(up, c)
	io.Copy(c, up)
}

func xslot() *Slot { return &Slot{Name: "x", key: "x"} }

func TestXrayEgressConnectsAndCarriesBytes(t *testing.T) {
	port := startTarget(t) // echoes after printing the source address
	p := startFakeProxy(t, nil)
	x := &XrayEgress{Addr: p.addr(), User: "u", Pass: "p"}
	c, err := x.DialTCP(context.Background(), xslot(), Fam4, "127.0.0.1", port, DialOpts{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	n, _ := c.Read(buf) // the target's first line
	if n == 0 {
		t.Fatal("nothing arrived through the tunnel")
	}
	c.Write([]byte("ping\n"))
	n, _ = io.ReadFull(c, buf[:5])
	if string(buf[:n]) != "ping\n" {
		t.Errorf("echo = %q", buf[:n])
	}
	if p.lastHost.Load() != "127.0.0.1" || p.lastPort.Load() != int64(port) {
		t.Errorf("proxy was asked for %v:%v", p.lastHost.Load(), p.lastPort.Load())
	}
}

func TestXrayEgressSendsDomainsAndIPv6(t *testing.T) {
	p := startFakeProxy(t, func(p *fakeProxy) { p.rep = repRefused })
	x := &XrayEgress{Addr: p.addr(), User: "u", Pass: "p"}
	x.DialTCP(context.Background(), xslot(), Fam4, "example.com", 443, DialOpts{})
	if p.lastHost.Load() != "example.com" {
		t.Errorf("domain: %v", p.lastHost.Load())
	}
	x.DialTCP(context.Background(), xslot(), Fam6, "2001:db8::1", 443, DialOpts{})
	if p.lastHost.Load() != "2001:db8::1" {
		t.Errorf("ipv6: %v", p.lastHost.Load())
	}
}

func TestXrayEgressReplyCodesAreClassified(t *testing.T) {
	cases := []struct {
		rep             byte
		retry, linkDown bool
	}{
		{repFailure, true, false},         // general failure: could be this adapter's path, try another
		{repNetUnreachable, true, false},  // likewise
		{repRefused, false, false},        // the far end said no: another adapter will hear the same
		{repCmdUnsupported, false, false}, // not an adapter problem
		{2, false, false},                 // ruleset block
	}
	for _, c := range cases {
		p := startFakeProxy(t, func(p *fakeProxy) { p.rep = c.rep })
		x := &XrayEgress{Addr: p.addr(), User: "u", Pass: "p"}
		_, err := x.DialTCP(context.Background(), xslot(), Fam4, "192.0.2.1", 80, DialOpts{})
		var ee *EgressError
		if !errors.As(err, &ee) {
			t.Fatalf("rep %d: want EgressError, got %v", c.rep, err)
		}
		if ee.Rep != c.rep || ee.Retry != c.retry || ee.LinkDown != c.linkDown {
			t.Errorf("rep %d: got retry=%v linkDown=%v rep=%d", c.rep, ee.Retry, ee.LinkDown, ee.Rep)
		}
	}
}

func TestXrayEgressWrongCredentialsSidelineTheAdapter(t *testing.T) {
	p := startFakeProxy(t, nil)
	x := &XrayEgress{Addr: p.addr(), User: "u", Pass: "WRONG"}
	_, err := x.DialTCP(context.Background(), xslot(), Fam4, "192.0.2.1", 80, DialOpts{})
	var ee *EgressError
	if !errors.As(err, &ee) || !ee.LinkDown {
		t.Fatalf("got %v", err)
	}
}

func TestXrayEgressDeadProxyAndUpHook(t *testing.T) {
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // nothing listens here any more
	x := &XrayEgress{Addr: addr, User: "u", Pass: "p"}
	_, err := x.DialTCP(context.Background(), xslot(), Fam4, "192.0.2.1", 80, DialOpts{})
	var ee *EgressError
	if !errors.As(err, &ee) || !ee.LinkDown || !ee.Retry {
		t.Fatalf("dead proxy: %v", err)
	}
	// With the Up hook saying down, the proxy is not even dialed.
	p := startFakeProxy(t, nil)
	x = &XrayEgress{Addr: p.addr(), User: "u", Pass: "p", Up: func() bool { return false }}
	if _, err := x.DialTCP(context.Background(), xslot(), Fam4, "192.0.2.1", 80, DialOpts{}); !errors.As(err, &ee) || !ee.LinkDown {
		t.Fatalf("Up=false: %v", err)
	}
	if p.accepted.Load() != 0 {
		t.Error("the proxy was dialed although the instance is down")
	}
}

func TestXrayEgressSlowTunnelTimesOutAndRetries(t *testing.T) {
	p := startFakeProxy(t, func(p *fakeProxy) { p.delay = 2 * time.Second })
	x := &XrayEgress{Addr: p.addr(), User: "u", Pass: "p", Handshake: 200 * time.Millisecond}
	start := time.Now()
	_, err := x.DialTCP(context.Background(), xslot(), Fam4, "192.0.2.1", 80, DialOpts{})
	var ee *EgressError
	if !errors.As(err, &ee) || !ee.Retry || ee.LinkDown {
		t.Fatalf("slow tunnel: want retry without linkDown, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Errorf("took %v, the handshake limit was 200ms", time.Since(start))
	}
}

func TestXrayEgressHonoursContextCancel(t *testing.T) {
	p := startFakeProxy(t, func(p *fakeProxy) { p.delay = 3 * time.Second })
	x := &XrayEgress{Addr: p.addr(), User: "u", Pass: "p"}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	start := time.Now()
	_, err := x.DialTCP(ctx, xslot(), Fam4, "192.0.2.1", 80, DialOpts{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Errorf("cancel took %v", time.Since(start))
	}
}

func TestXrayEgressUDPRoundTrip(t *testing.T) {
	p := startFakeProxy(t, nil)
	x := &XrayEgress{Addr: p.addr(), User: "u", Pass: "p"}
	pc, err := x.ListenUDP(context.Background(), xslot(), Fam4)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dst := &net.UDPAddr{IP: net.ParseIP("192.0.2.7"), Port: 5353}
	if n, err := pc.WriteTo([]byte("query"), dst); err != nil || n != 5 {
		t.Fatalf("WriteTo: %d %v", n, err)
	}
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 100)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "query" {
		t.Errorf("payload %q", buf[:n])
	}
	if ua := from.(*net.UDPAddr); !ua.IP.Equal(dst.IP) || ua.Port != dst.Port {
		t.Errorf("source %v, want %v: replies must carry the remote's address", from, dst)
	}
	// IPv6 destinations use their own address type.
	dst6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::9"), Port: 443}
	pc.WriteTo([]byte("v6"), dst6)
	n, from, err = pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "v6" || !from.(*net.UDPAddr).IP.Equal(dst6.IP) {
		t.Errorf("v6: %q %v %v", buf[:n], from, err)
	}
}

func TestXrayEgressUDPIgnoresStrangers(t *testing.T) {
	p := startFakeProxy(t, nil)
	x := &XrayEgress{Addr: p.addr(), User: "u", Pass: "p"}
	pc, err := x.ListenUDP(context.Background(), xslot(), Fam4)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	// Another local process throws a datagram at our socket: it must not be taken for a reply.
	evil, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer evil.Close()
	evil.WriteToUDP([]byte{0, 0, 0, 1, 6, 6, 6, 6, 0, 80, 'x', 'x', 'x'}, pc.LocalAddr().(*net.UDPAddr))
	pc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, from, err := pc.ReadFrom(make([]byte, 50)); err == nil {
		t.Fatalf("accepted a datagram from a stranger: %d bytes from %v", n, from)
	}
}

func TestXrayEgressUDPEndsWhenProxyDies(t *testing.T) {
	p := startFakeProxy(t, nil)
	x := &XrayEgress{Addr: p.addr(), User: "u", Pass: "p"}
	pc, err := x.ListenUDP(context.Background(), xslot(), Fam4)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	pc.(*socksPacketConn).ctrl.Close() // as if the Xray process had gone away
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := pc.ReadFrom(make([]byte, 10)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a read on a dead association should fail at once, not time out: %v", err)
	}
}

func TestXrayEgressUDPErrors(t *testing.T) {
	var ee *EgressError
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()
	x := &XrayEgress{Addr: dead, User: "u", Pass: "p"}
	if _, err := x.ListenUDP(context.Background(), xslot(), Fam4); !errors.As(err, &ee) || !ee.LinkDown {
		t.Errorf("dead proxy: %v", err)
	}
	p := startFakeProxy(t, nil)
	x = &XrayEgress{Addr: p.addr(), User: "u", Pass: "p", Up: func() bool { return false }}
	if _, err := x.ListenUDP(context.Background(), xslot(), Fam4); !errors.As(err, &ee) || !ee.LinkDown {
		t.Errorf("Up=false: %v", err)
	}
	x = &XrayEgress{Addr: p.addr(), User: "u", Pass: "WRONG"}
	if _, err := x.ListenUDP(context.Background(), xslot(), Fam4); !errors.As(err, &ee) || !ee.LinkDown {
		t.Errorf("wrong credentials: %v", err)
	}
}

// End to end through the Balancer: two adapters, one tunnelled and one direct. Flows to a healthy
// destination work on both; when the tunnel's instance dies, flows keep working on the other.
func TestBalancerMixesTunnelAndDirect(t *testing.T) {
	needLoopbackAliases(t)
	port := startTarget(t)
	p := startFakeProxy(t, nil)
	var up atomic.Bool
	up.Store(true)
	s := NewScheduler([]nics.Nic{nic("tun", "127.0.0.2", 1), nic("raw", "127.0.0.3", 1)})
	s.SetEgress("tun", &XrayEgress{Addr: p.addr(), User: "u", Pass: "p", Up: up.Load})
	b := NewBalancer(s)
	b.ConnectTimeout = 2 * time.Second

	used := map[string]int{}
	for i := 0; i < 20; i++ {
		c, sl, _, err := b.DialTCP(context.Background(), "127.0.0.1", port)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		used[sl.Name]++
		c.Close()
		s.Release(sl)
	}
	if used["tun"] == 0 || used["raw"] == 0 {
		t.Errorf("flows should use both adapters: %v", used)
	}

	up.Store(false) // the Xray instance dies
	for i := 0; i < 20; i++ {
		c, sl, _, err := b.DialTCP(context.Background(), "127.0.0.1", port)
		if err != nil {
			t.Fatalf("after the instance died, dial %d: %v", i, err)
		}
		if sl.Name != "raw" {
			t.Fatalf("dial %d went through the dead tunnel (%s)", i, sl.Name)
		}
		c.Close()
		s.Release(sl)
	}
}

func TestProbeGoesThroughTheTunnel(t *testing.T) {
	needLoopbackAliases(t)
	port := startTarget(t)
	p := startFakeProxy(t, nil)
	old := probeTargets
	defer func() { probeTargets = old }()
	probeTargets[Fam4] = []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}

	s := NewScheduler([]nics.Nic{nic("tun", "127.0.0.2", 1)})
	s.SetEgress("tun", &XrayEgress{Addr: p.addr(), User: "u", Pass: "p"})
	s.mu.Lock()
	sl := s.slots[0]
	s.mu.Unlock()
	if !probe(sl, Fam4) {
		t.Fatal("probe through a working tunnel failed")
	}
	if p.accepted.Load() == 0 {
		t.Error("the probe did not use the tunnel")
	}
	s.SetEgress("tun", &XrayEgress{Addr: p.addr(), User: "u", Pass: "BAD"})
	if probe(sl, Fam4) {
		t.Error("probe must fail when the tunnel is broken, even if the adapter has internet")
	}
}

// serveUDP answers UDP ASSOCIATE: it opens a relay socket, tells the client where it is, and echoes
// every datagram back with the destination as the source address, until the control connection ends.
func (p *fakeProxy) serveUDP(c net.Conn) {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer u.Close()
	port := u.LocalAddr().(*net.UDPAddr).Port
	p.udpRelays.Add(1)
	c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
	go func() { io.Copy(io.Discard, c); u.Close() }() // control connection closed: end the association
	buf := make([]byte, 64<<10)
	for {
		n, from, err := u.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 10 {
			continue
		}
		if dst, ok := udpHeaderDst(buf[:n]); ok {
			p.lastUDPDst.Store(dst)
		}
		// The reply is the same datagram: header (with the destination as source) + payload.
		u.WriteToUDP(append([]byte(nil), buf[:n]...), from)
	}
}

// DNS must go to the configured resolver through the tunnel, never to the router's private address
// the app asked, and the app must still see the reply as coming from the address it queried.
func TestXrayEgressSendsDNSToTheConfiguredResolver(t *testing.T) {
	p := startFakeProxy(t, func(p *fakeProxy) { p.rep = repRefused })
	x := &XrayEgress{Addr: p.addr(), User: "u", Pass: "p", DNS: "9.9.9.9"}
	x.DialTCP(context.Background(), xslot(), Fam4, "192.168.1.1", 53, DialOpts{})
	if p.lastHost.Load() != "9.9.9.9" || p.lastPort.Load() != 53 {
		t.Errorf("TCP DNS went to %v:%v", p.lastHost.Load(), p.lastPort.Load())
	}
	x.DialTCP(context.Background(), xslot(), Fam4, "192.168.1.1", 443, DialOpts{})
	if p.lastHost.Load() != "192.168.1.1" {
		t.Errorf("only port 53 may be redirected, but %v was dialed for port 443", p.lastHost.Load())
	}
}

func TestXrayEgressUDPDNSRewriteAndReplySource(t *testing.T) {
	p := startFakeProxy(t, nil)
	x := &XrayEgress{Addr: p.addr(), User: "u", Pass: "p", DNS: "9.9.9.9"}
	pc, err := x.ListenUDP(context.Background(), xslot(), Fam4)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	router := &net.UDPAddr{IP: net.ParseIP("192.168.1.1"), Port: 53}
	pc.WriteTo([]byte("who is example.com"), router)
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 100)
	n, from, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "who is example.com" {
		t.Fatalf("%q %v", buf[:n], err)
	}
	if ua := from.(*net.UDPAddr); !ua.IP.Equal(router.IP) || ua.Port != 53 {
		t.Errorf("reply shown as from %v, want the queried %v", from, router)
	}
	// The fake relay echoes the header it was given, so it saw where the query was really sent.
	if got := p.lastUDPDst.Load(); got != "9.9.9.9:53" {
		t.Errorf("the query left the tunnel client addressed to %v, want 9.9.9.9:53", got)
	}
	// Non-DNS traffic is untouched.
	other := &net.UDPAddr{IP: net.ParseIP("192.0.2.9"), Port: 443}
	pc.WriteTo([]byte("quic"), other)
	_, from, _ = pc.ReadFrom(buf)
	if ua := from.(*net.UDPAddr); !ua.IP.Equal(other.IP) || ua.Port != 443 || p.lastUDPDst.Load() != "192.0.2.9:443" {
		t.Errorf("non-DNS datagram was altered: from %v dst %v", from, p.lastUDPDst.Load())
	}
}

func udpHeaderDst(b []byte) (string, bool) {
	if len(b) < 10 {
		return "", false
	}
	switch b[3] {
	case 1:
		return net.JoinHostPort(net.IP(b[4:8]).String(), strconv.Itoa(int(b[8])<<8|int(b[9]))), true
	case 4:
		if len(b) < 22 {
			return "", false
		}
		return net.JoinHostPort(net.IP(b[4:20]).String(), strconv.Itoa(int(b[20])<<8|int(b[21]))), true
	}
	return "", false
}
