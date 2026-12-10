package xray

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ParseLink parses a share link into a Profile (without an ID: the store assigns one). Only
// vless:// is understood so far; other schemes get an "unsupported" error that names the scheme,
// never a guess.
//
// A link with allowInsecure=1 (or insecure=1) is not passed through: Xray-core refuses such configs.
// The profile gets NeedsPin, and cannot start until a certificate has been pinned (Profile.Ready).
func ParseLink(link string) (Profile, error) {
	link = strings.TrimSpace(link)
	scheme, _, ok := strings.Cut(link, "://")
	if !ok {
		return Profile{}, errors.New("not a share link (no scheme://)")
	}
	switch strings.ToLower(scheme) {
	case "vless":
		return parseVLESS(link)
	case "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic":
		return Profile{}, fmt.Errorf("%s:// links are not supported yet", strings.ToLower(scheme))
	}
	return Profile{}, fmt.Errorf("unknown link scheme %q", scheme)
}

func parseVLESS(link string) (Profile, error) {
	u, err := url.Parse(link)
	if err != nil {
		// The error text of net/url echoes the whole link, UUID included: do not pass it on.
		return Profile{}, errors.New("malformed vless link")
	}
	if u.User == nil || u.User.Username() == "" {
		return Profile{}, errors.New("vless link has no id before the @")
	}
	host := u.Hostname()
	if host == "" {
		return Profile{}, errors.New("vless link has no server")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return Profile{}, errors.New("vless link has no valid port")
	}
	q := u.Query()
	get := func(keys ...string) string {
		for _, k := range keys {
			if v := q.Get(k); v != "" {
				return v
			}
		}
		return ""
	}

	p := Profile{
		Name:        u.Fragment,
		Protocol:    "vless",
		Server:      host,
		Port:        port,
		UUID:        u.User.Username(),
		Encryption:  get("encryption"),
		Flow:        get("flow"),
		Network:     strings.ToLower(get("type")),
		Security:    strings.ToLower(get("security")),
		SNI:         get("sni", "peer"),
		Fingerprint: get("fp"),
		PublicKey:   get("pbk"),
		ShortID:     get("sid"),
		SpiderX:     get("spx"),
	}
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", host, port)
	}
	if p.Encryption == "" {
		p.Encryption = "none"
	}
	if p.Network == "" {
		p.Network = "tcp"
	}
	if p.Security == "" {
		p.Security = "none"
	}
	if t := get("headerType"); t != "" && t != "none" {
		return Profile{}, fmt.Errorf("headerType %q is not supported", t)
	}
	if a := get("alpn"); a != "" {
		for _, s := range strings.Split(a, ",") {
			if s = strings.TrimSpace(s); s != "" {
				p.ALPN = append(p.ALPN, s)
			}
		}
	}

	if p.Security == "tls" {
		// Name checks need a name. With no sni, a host name is the natural one; an IP address is not.
		if p.SNI == "" && !isIP(host) {
			p.SNI = host
		}
		if skipVerify(get("allowInsecure", "insecure")) {
			p.NeedsPin = true
		}
	}
	// Read the pin even when security is not tls: Validate then refuses the contradiction instead of
	// the pin being dropped and the user believing a plaintext link is pinned.
	if v := get("pcs", "pinnedPeerCertSha256"); v != "" {
		pins, err := NormalizePins(v)
		if err != nil {
			return Profile{}, err
		}
		p.PinnedPeerCertSHA256 = pins
	}
	p.VerifyPeerCertByName = get("vcn", "verifyPeerCertByName")
	if p.Security == "tls" || p.Security == "reality" {
		if p.Fingerprint == "" {
			p.Fingerprint = "chrome"
		}
	}
	if err := p.Validate(); err != nil {
		return Profile{}, err
	}
	return p, nil
}

func skipVerify(v string) bool {
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
