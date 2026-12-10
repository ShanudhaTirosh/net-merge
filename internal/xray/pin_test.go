package xray

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchCertificatesMatchesWhatXrayPins(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	want := sha256.Sum256(srv.Certificate().Raw)

	// The server name does not match the certificate, as with a borrowed SNI: still readable.
	certs, err := FetchCertificates(context.Background(), nil, srv.Listener.Addr().String(), "zoom.us", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) == 0 || certs[0].SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("got %+v, want leaf %x", certs, want)
	}
	if _, err := NormalizePins(certs[0].SHA256); err != nil {
		t.Errorf("the fingerprint is not in the form Xray takes: %v", err)
	}
}

func TestFetchCertificatesUsesTheGivenDialer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	used := false
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		used = true
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	if _, err := FetchCertificates(context.Background(), dial, srv.Listener.Addr().String(), "x.example", nil); err != nil || !used {
		t.Fatalf("err=%v used=%v: the lookup must go through the adapter-bound dialer", err, used)
	}
}

func TestFetchCertificatesErrors(t *testing.T) {
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if _, err := FetchCertificates(context.Background(), nil, addr, "x.example", nil); err == nil {
		t.Error("a closed port must be an error")
	}
	// Not a TLS server at all.
	plain, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer plain.Close()
	go func() {
		c, err := plain.Accept()
		if err == nil {
			c.Write([]byte("HTTP/1.0 200 OK\r\n\r\nnot tls"))
			c.Close()
		}
	}()
	if _, err := FetchCertificates(context.Background(), nil, plain.Addr().String(), "x.example", nil); err == nil {
		t.Error("a server that does not speak TLS must be an error")
	}
}
