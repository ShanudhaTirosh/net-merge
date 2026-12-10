// Package xray turns share links into profiles and profiles into Xray-core configs. It has no
// dependencies on the rest of net-merge, so it can be tested anywhere; the engine only sees a
// loopback SOCKS5 address (see engine.XrayEgress).
package xray

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Profile is one outbound server. Secrets (UUID, REALITY keys) live only in profiles.json, which is
// written 0600; String never prints them, so a profile logged by accident leaks nothing.
type Profile struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"` // "vless"
	Server   string `json:"server"`
	Port     int    `json:"port"`

	UUID       string `json:"uuid"`
	Encryption string `json:"encryption,omitempty"` // VLESS encryption; "none" when empty
	Flow       string `json:"flow,omitempty"`       // "" or "xtls-rprx-vision"

	Network  string   `json:"network"`  // "tcp"; more transports come later
	Security string   `json:"security"` // "none", "tls" or "reality"
	SNI      string   `json:"sni,omitempty"`
	ALPN     []string `json:"alpn,omitempty"`
	// Fingerprint is the uTLS ClientHello to imitate ("chrome", "firefox", ...).
	Fingerprint string `json:"fingerprint,omitempty"`

	// Certificate trust for security "tls". Xray-core no longer has allowInsecure: the only ways to
	// trust a server whose certificate does not match its name are to pin the certificate or to
	// verify it against another name. With neither set, normal CA verification applies.
	PinnedPeerCertSHA256 []string `json:"pinned_peer_cert_sha256,omitempty"` // 64 hex chars each
	VerifyPeerCertByName string   `json:"verify_peer_cert_by_name,omitempty"`
	// NeedsPin is set when the share link asked to skip verification (allowInsecure=1). Such a
	// profile cannot be started until the user has confirmed a certificate to pin (see Ready).
	NeedsPin bool `json:"needs_pin,omitempty"`

	// REALITY (security "reality").
	PublicKey string `json:"public_key,omitempty"`
	ShortID   string `json:"short_id,omitempty"`
	SpiderX   string `json:"spider_x,omitempty"`

	// Mux is off by default: it puts many streams on one connection, which works against spreading
	// flows over links.
	Mux bool `json:"mux,omitempty"`
}

// String is safe to log: no UUID, no keys.
func (p Profile) String() string {
	name := p.Name
	if name == "" {
		name = p.ID
	}
	return fmt.Sprintf("%s (%s %s:%d)", name, p.Protocol, p.Server, p.Port)
}

var (
	// ErrNeedsPin means the link asked to skip certificate verification, which Xray-core no longer
	// supports. Pin the server's certificate instead.
	ErrNeedsPin = errors.New("this link skips certificate verification (allowInsecure), which Xray no longer allows: pin the server certificate instead")
	hexSHA256   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uuidRe      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// NewID returns a short random profile id.
func NewID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// NormalizePins accepts SHA-256 fingerprints as hex, with or without colons, separated by commas or
// spaces, in any case, and returns them as lowercase 64-character hex. Xray-core rejects other
// shapes (base64, arrays), so they are refused here with a clearer message.
func NormalizePins(s string) ([]string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		f = strings.ToLower(strings.ReplaceAll(f, ":", ""))
		if !hexSHA256.MatchString(f) {
			return nil, fmt.Errorf("%q is not a SHA-256 fingerprint (want 64 hex characters)", f)
		}
		out = append(out, f)
	}
	return out, nil
}

// Validate checks the profile is well formed. It does not check it can be started: see Ready.
func (p *Profile) Validate() error {
	if p.Protocol != "vless" {
		return fmt.Errorf("protocol %q is not supported yet (only vless)", p.Protocol)
	}
	if strings.TrimSpace(p.Server) == "" {
		return errors.New("server is empty")
	}
	if p.Port < 1 || p.Port > 65535 {
		return fmt.Errorf("port %d is out of range", p.Port)
	}
	if !uuidRe.MatchString(p.UUID) && (len(p.UUID) == 0 || len(p.UUID) > 30) {
		return errors.New("id must be a UUID or a string of 1 to 30 bytes")
	}
	switch p.Flow {
	case "", "xtls-rprx-vision":
	default:
		return fmt.Errorf("flow %q is not supported", p.Flow)
	}
	if p.Network != "tcp" {
		return fmt.Errorf("network %q is not supported yet (only tcp)", p.Network)
	}
	switch p.Security {
	case "none":
	case "tls":
		// The advisory GHSA-5wf9-h793-w73c is about pinning with an empty serverName, so a name is
		// always required.
		if p.SNI == "" {
			return errors.New("tls needs a server name (sni)")
		}
	case "reality":
		if p.SNI == "" || p.PublicKey == "" {
			return errors.New("reality needs sni and public key")
		}
		if p.Fingerprint == "" {
			return errors.New("reality needs a fingerprint")
		}
	default:
		return fmt.Errorf("security %q is not supported", p.Security)
	}
	for _, pin := range p.PinnedPeerCertSHA256 {
		if !hexSHA256.MatchString(pin) {
			return fmt.Errorf("pinned fingerprint %q is not 64 lowercase hex characters", pin)
		}
	}
	if p.Security != "tls" && (len(p.PinnedPeerCertSHA256) > 0 || p.VerifyPeerCertByName != "") {
		return errors.New("certificate pinning only applies to security tls")
	}
	return nil
}

// Ready is Validate plus what is needed to start: a profile whose link skipped verification must
// have a pinned certificate first.
func (p *Profile) Ready() error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.NeedsPin && len(p.PinnedPeerCertSHA256) == 0 && p.VerifyPeerCertByName == "" {
		return ErrNeedsPin
	}
	return nil
}

// isIP reports whether s is an IP literal.
func isIP(s string) bool { _, err := netip.ParseAddr(s); return err == nil }
