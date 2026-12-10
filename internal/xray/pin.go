package xray

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"time"
)

// CertInfo describes one certificate the server presented.
type CertInfo struct {
	Subject  string
	Issuer   string
	NotAfter time.Time
	IsCA     bool
	SHA256   string // of the DER encoding: what pinnedPeerCertSha256 takes
	DNSNames []string
}

// DialFunc opens the connection to the server; pass one bound to an adapter to ask through it.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// FetchCertificates connects to addr, does the TLS handshake with the given server name and returns
// the certificate chain the server presented, leaf first, for the user to review and pin.
//
// Verification is switched off here on purpose and only here: the point is to read the certificate
// the server shows so a person can decide whether to trust it. No application data is sent, and
// nothing learned this way is trusted until the user confirms the fingerprint.
func FetchCertificates(ctx context.Context, dial DialFunc, addr, serverName string, alpn []string) ([]CertInfo, error) {
	if dial == nil {
		d := net.Dialer{Timeout: 10 * time.Second}
		dial = d.DialContext
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		raw.SetDeadline(dl)
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName:         serverName,
		NextProtos:         alpn,
		InsecureSkipVerify: true, // read-only: see the function comment
		MinVersion:         tls.VersionTLS12,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("the server presented no certificate")
	}
	out := make([]CertInfo, 0, len(state.PeerCertificates))
	for _, c := range state.PeerCertificates {
		sum := sha256.Sum256(c.Raw)
		out = append(out, CertInfo{
			Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotAfter: c.NotAfter,
			IsCA: c.IsCA, SHA256: hex.EncodeToString(sum[:]), DNSNames: c.DNSNames,
		})
	}
	return out, nil
}
