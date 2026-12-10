package engine

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"net-merge/internal/nics"
	"net-merge/internal/xray"
)

// These tests run a real Xray-core: a VLESS+TLS server with a self-signed certificate and a client
// built by xray.BuildConfig, bound to the loopback adapter. They need the binary, so they run only
// when NETMERGE_XRAY_BIN points to one (CI downloads a pinned release):
//
//	NETMERGE_XRAY_BIN=/path/to/xray go test ./internal/engine -run RealXray -v
func needXray(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("NETMERGE_XRAY_BIN")
	if bin == "" {
		t.Skip("NETMERGE_XRAY_BIN is not set")
	}
	if runtime.GOOS != "linux" {
		t.Skip("the loopback-adapter binding used here is Linux-only")
	}
	return bin
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// startXray runs bin with the config on stdin and waits until addr accepts connections.
func startXray(t *testing.T, bin string, cfg []byte, addr string) {
	t.Helper()
	cmd := exec.Command(bin, "run", "-c", "stdin:")
	cmd.Stdin = bytes.NewReader(cfg)
	var out lockedBuf
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Logf("xray (%s) output:\n%s", addr, out.String())
		}
	})
	for i := 0; i < 100; i++ {
		if c, err := net.DialTimeout("tcp4", addr, 100*time.Millisecond); err == nil {
			c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("xray did not start listening on %s:\n%s", addr, out.String())
}

// selfSigned writes a certificate for an unrelated name and returns its SHA-256 as Xray wants it.
func selfSigned(t *testing.T, dir string) (certFile, keyFile, pin string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "not-the-sni.invalid"},
		DNSNames:     []string{"not-the-sni.invalid"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600)
	sum := sha256.Sum256(der)
	return certFile, keyFile, hex.EncodeToString(sum[:])
}

func startRealServer(t *testing.T, bin, uuid string) (port int, pin string) {
	t.Helper()
	cert, key, pin := selfSigned(t, t.TempDir())
	port = freePort(t)
	cfg, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "debug"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": uuid}}, "decryption": "none"},
			"streamSettings": map[string]any{
				"network": "tcp", "security": "tls",
				"tlsSettings": map[string]any{
					"alpn":         []string{"h2", "http/1.1"},
					"certificates": []any{map[string]any{"certificateFile": cert, "keyFile": key}},
				},
			},
		}},
		// Xray 26 blocks loopback and private targets in freedom by default; the test target is on
		// loopback, so allow it on this test server.
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
			"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
		}}},
	})
	startXray(t, bin, cfg, fmt.Sprintf("127.0.0.1:%d", port))
	return port, pin
}

// startRealClient builds the client config the way the product does and starts Xray with it.
func startRealClient(t *testing.T, bin string, p xray.Profile) *XrayEgress {
	t.Helper()
	o := xray.Options{Interface: "lo", ListenPort: freePort(t), User: "nm", Pass: "s3cret-" + xray.NewID(), LogLevel: "debug"}
	cfg, err := xray.BuildConfig(p, o)
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", o.ListenPort)
	startXray(t, bin, cfg, addr)
	return &XrayEgress{Addr: addr, User: o.User, Pass: o.Pass, Handshake: 5 * time.Second}
}

const itUUID = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"

func linkTo(port int) string {
	// The same shape as a typical share link: the SNI is not the server's certificate name, and the
	// link asks to skip verification.
	return fmt.Sprintf("vless://%s@127.0.0.1:%d?encryption=none&security=tls&sni=zoom.us&fp=chrome&alpn=h2%%2Chttp%%2F1.1&allowInsecure=1&type=tcp#it", itUUID, port)
}

func TestRealXrayPinnedTunnelCarriesTraffic(t *testing.T) {
	bin := needXray(t)
	srvPort, pin := startRealServer(t, bin, itUUID)
	target := startTarget(t)

	p, err := xray.ParseLink(linkTo(srvPort))
	if err != nil {
		t.Fatal(err)
	}
	// As imported, the profile must not start: Xray would refuse allowInsecure anyway.
	if _, err := xray.BuildConfig(p, xray.Options{Interface: "lo", ListenPort: 1, User: "u", Pass: "p"}); !errors.Is(err, xray.ErrNeedsPin) {
		t.Fatalf("an unpinned allowInsecure profile built a config: %v", err)
	}
	p.PinnedPeerCertSHA256 = []string{pin}
	x := startRealClient(t, bin, p)

	c, err := x.DialTCP(context.Background(), xslot(), Fam4, "127.0.0.1", target, DialOpts{})
	if err != nil {
		t.Fatalf("dial through the real tunnel: %v", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	first := make([]byte, 32)
	n, _ := c.Read(first) // the target announces the address it saw
	if n == 0 {
		t.Fatal("nothing came back through the tunnel")
	}
	c.Write([]byte("hello through vless\n"))
	got := make([]byte, len("hello through vless\n"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello through vless\n" {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func TestRealXrayWrongPinIsRefused(t *testing.T) {
	bin := needXray(t)
	srvPort, _ := startRealServer(t, bin, itUUID)
	target := startTarget(t)

	p, err := xray.ParseLink(linkTo(srvPort))
	if err != nil {
		t.Fatal(err)
	}
	p.PinnedPeerCertSHA256 = []string{strings.Repeat("ab", 32)} // not the server's certificate
	x := startRealClient(t, bin, p)

	c, err := x.DialTCP(context.Background(), xslot(), Fam4, "127.0.0.1", target, DialOpts{})
	if err == nil {
		// Xray may accept the SOCKS CONNECT and then fail the upstream: the data must never flow.
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 16)
		if n, _ := c.Read(buf); n > 0 {
			t.Fatalf("traffic flowed through a tunnel whose certificate does not match the pin: %q", buf[:n])
		}
	}
}

// The scheduler path end to end: a real tunnel and a direct adapter, then the tunnel's Xray dies.
func TestRealXrayBalancerFailsOverWhenInstanceDies(t *testing.T) {
	bin := needXray(t)
	needLoopbackAliases(t)
	srvPort, pin := startRealServer(t, bin, itUUID)
	target := startTarget(t)
	p, _ := xray.ParseLink(linkTo(srvPort))
	p.PinnedPeerCertSHA256 = []string{pin}

	o := xray.Options{Interface: "lo", ListenPort: freePort(t), User: "nm", Pass: "pw-" + xray.NewID()}
	cfg, err := xray.BuildConfig(p, o)
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", o.ListenPort)
	cmd := exec.Command(bin, "run", "-c", "stdin:")
	cmd.Stdin = bytes.NewReader(cfg)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	for i := 0; i < 100; i++ {
		if c, err := net.DialTimeout("tcp4", addr, 100*time.Millisecond); err == nil {
			c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	s := NewScheduler(nicsFor("tun", "127.0.0.2", "raw", "127.0.0.3"))
	s.SetEgress("tun", &XrayEgress{Addr: addr, User: o.User, Pass: o.Pass, Handshake: 5 * time.Second})
	b := NewBalancer(s)
	b.ConnectTimeout = 3 * time.Second

	used := map[string]int{}
	for i := 0; i < 10; i++ {
		c, sl, _, err := b.DialTCP(context.Background(), "127.0.0.1", target)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		used[sl.Name]++
		c.Close()
		s.Release(sl)
	}
	if used["tun"] == 0 || used["raw"] == 0 {
		t.Fatalf("both adapters should carry flows: %v", used)
	}

	cmd.Process.Kill() // the instance dies
	cmd.Wait()
	for i := 0; i < 10; i++ {
		c, sl, _, err := b.DialTCP(context.Background(), "127.0.0.1", target)
		if err != nil {
			t.Fatalf("after the instance died, dial %d failed instead of failing over: %v", i, err)
		}
		if sl.Name != "raw" {
			t.Fatalf("flow %d still went to the dead tunnel", i)
		}
		c.Close()
		s.Release(sl)
	}
}

func nicsFor(pairs ...string) []nics.Nic {
	var out []nics.Nic
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, nic(pairs[i], pairs[i+1], 1))
	}
	return out
}

func startUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := u.ReadFromUDP(buf)
			if err != nil {
				return
			}
			u.WriteToUDP(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	return u.LocalAddr().(*net.UDPAddr)
}

// UDP (DNS, QUIC, games) must work through the tunnel, carried by VLESS's XUDP.
func TestRealXrayUDPThroughTunnel(t *testing.T) {
	bin := needXray(t)
	srvPort, pin := startRealServer(t, bin, itUUID)
	echo := startUDPEcho(t)
	p, _ := xray.ParseLink(linkTo(srvPort))
	p.PinnedPeerCertSHA256 = []string{pin}
	x := startRealClient(t, bin, p)

	pc, err := x.ListenUDP(context.Background(), xslot(), Fam4)
	if err != nil {
		t.Fatalf("UDP associate with the real Xray: %v", err)
	}
	defer pc.Close()
	pc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := pc.WriteTo([]byte("ping"), echo); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no UDP reply through the tunnel: %v", err)
	}
	if string(buf[:n]) != "echo:ping" || from.(*net.UDPAddr).Port != echo.Port {
		t.Errorf("got %q from %v", buf[:n], from)
	}
	// Several datagrams on one association, as a DNS client or a game would send.
	for i := 0; i < 5; i++ {
		msg := fmt.Sprintf("m%d", i)
		pc.WriteTo([]byte(msg), echo)
		n, _, err := pc.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "echo:"+msg {
			t.Fatalf("datagram %d: %q %v", i, buf[:n], err)
		}
	}
}

// Does the proxy's UDP port honour the SOCKS password? A datagram sent straight to it, with no TCP
// association, shows whether another local user could use the tunnel without the credentials.
func TestRealXrayUDPPortWithoutAssociation(t *testing.T) {
	bin := needXray(t)
	srvPort, pin := startRealServer(t, bin, itUUID)
	echo := startUDPEcho(t)
	p, _ := xray.ParseLink(linkTo(srvPort))
	p.PinnedPeerCertSHA256 = []string{pin}
	x := startRealClient(t, bin, p)

	u, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer u.Close()
	relay, _ := net.ResolveUDPAddr("udp4", x.Addr)
	pkt := append([]byte{0, 0, 0, 1, 127, 0, 0, 1, byte(echo.Port >> 8), byte(echo.Port)}, "sneaky"...)
	u.WriteToUDP(pkt, relay)
	u.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 200)
	n, _, err := u.ReadFromUDP(buf)
	if err == nil {
		t.Logf("FINDING: the UDP port relayed a datagram with no authentication (%d bytes back)", n)
		t.Fail()
	}
}

// An app asking the router's private DNS address must get its answer from the configured resolver,
// through the real tunnel, and see the reply as coming from the router it asked.
func TestRealXrayDNSIsRedirectedThroughTheTunnel(t *testing.T) {
	bin := needXray(t)
	resolver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
	if err != nil {
		t.Skipf("cannot listen on 127.0.0.1:53 (needs root, and the port free): %v", err)
	}
	t.Cleanup(func() { resolver.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := resolver.ReadFromUDP(buf)
			if err != nil {
				return
			}
			resolver.WriteToUDP(append([]byte("answer:"), buf[:n]...), from)
		}
	}()
	srvPort, pin := startRealServer(t, bin, itUUID)
	p, _ := xray.ParseLink(linkTo(srvPort))
	p.PinnedPeerCertSHA256 = []string{pin}
	x := startRealClient(t, bin, p)
	x.DNS = "127.0.0.1"

	pc, err := x.ListenUDP(context.Background(), xslot(), Fam4)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	router := &net.UDPAddr{IP: net.ParseIP("192.168.1.1"), Port: 53}
	pc.SetDeadline(time.Now().Add(5 * time.Second))
	pc.WriteTo([]byte("example.com?"), router)
	buf := make([]byte, 200)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no DNS answer through the tunnel: %v", err)
	}
	if string(buf[:n]) != "answer:example.com?" {
		t.Errorf("answer %q", buf[:n])
	}
	if ua := from.(*net.UDPAddr); !ua.IP.Equal(router.IP) || ua.Port != 53 {
		t.Errorf("answer shown as from %v, want the queried router %v", from, router)
	}
}
