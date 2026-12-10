package xray

import (
	"errors"
	"strings"
	"testing"
)

const testUUID = "11111111-2222-3333-4444-555555555555"

// The shape of the link this work started from, with a made-up id: a TLS link whose SNI is not the
// server's name and which asks to skip certificate verification.
const sniLink = "vless://" + testUUID + "@sg7.n-x-p.store:443?alpn=h2%2Chttp%2F1.1&encryption=none&fp=chrome&security=tls&allowInsecure=1&sni=zoom.us&type=tcp#%20-%20%F0%9F%94%B0%20ShiftLK%20-%20TEST%20LF74A%20-%20SLT%20ZOOM%20(Fibre%2C%204G%2C%20ADSL)"

const goodPin = "e4aa7ea894c9514ca42831cb0c7548a8eabd5e6f588702b9989790c4985d1b2f"

func TestParseLinkSNIAllowInsecure(t *testing.T) {
	p, err := ParseLink(sniLink)
	if err != nil {
		t.Fatal(err)
	}
	want := Profile{
		Name: " - \U0001F530 ShiftLK - TEST LF74A - SLT ZOOM (Fibre, 4G, ADSL)", Protocol: "vless",
		Server: "sg7.n-x-p.store", Port: 443, UUID: testUUID, Encryption: "none",
		Network: "tcp", Security: "tls", SNI: "zoom.us", ALPN: []string{"h2", "http/1.1"},
		Fingerprint: "chrome", NeedsPin: true,
	}
	if p.Name != want.Name || p.Server != want.Server || p.Port != want.Port || p.UUID != want.UUID ||
		p.Encryption != want.Encryption || p.Network != want.Network || p.Security != want.Security ||
		p.SNI != want.SNI || p.Fingerprint != want.Fingerprint || !p.NeedsPin ||
		strings.Join(p.ALPN, "|") != "h2|http/1.1" {
		t.Fatalf("parsed wrong:\n got %+v\nwant %+v", p, want)
	}
	// Xray refuses allowInsecure, so this profile must not start until a certificate is pinned.
	if err := p.Ready(); !errors.Is(err, ErrNeedsPin) {
		t.Fatalf("Ready() = %v, want ErrNeedsPin", err)
	}
	p.PinnedPeerCertSHA256 = []string{goodPin}
	if err := p.Ready(); err != nil {
		t.Fatalf("after pinning: %v", err)
	}
}

func TestParseLinkDefaults(t *testing.T) {
	p, err := ParseLink("vless://" + testUUID + "@example.com:8443?security=tls")
	if err != nil {
		t.Fatal(err)
	}
	if p.SNI != "example.com" || p.Fingerprint != "chrome" || p.Network != "tcp" || p.Encryption != "none" || p.NeedsPin {
		t.Errorf("defaults wrong: %+v", p)
	}
	if p.Name != "example.com:8443" {
		t.Errorf("name = %q", p.Name)
	}
	// An IP address is not a usable TLS server name, so one has to be given.
	if _, err := ParseLink("vless://" + testUUID + "@203.0.113.7:443?security=tls"); err == nil {
		t.Error("tls to an IP address with no sni must be refused")
	}
	if _, err := ParseLink("vless://" + testUUID + "@[2001:db8::1]:443?security=tls&sni=a.example"); err != nil {
		t.Errorf("IPv6 server: %v", err)
	}
}

func TestParseLinkPinsAndReality(t *testing.T) {
	p, err := ParseLink("vless://" + testUUID + "@h.example:443?security=tls&pcs=" + strings.ToUpper(goodPin[:32]) + ":" + goodPin[32:])
	if err != nil {
		t.Fatal(err)
	}
	if len(p.PinnedPeerCertSHA256) != 1 || p.PinnedPeerCertSHA256[0] != goodPin {
		t.Errorf("pin not normalized: %v", p.PinnedPeerCertSHA256)
	}
	r, err := ParseLink("vless://" + testUUID + "@h.example:443?security=reality&sni=www.example.com&fp=firefox&pbk=KEY&sid=ab&flow=xtls-rprx-vision")
	if err != nil {
		t.Fatal(err)
	}
	if r.Security != "reality" || r.PublicKey != "KEY" || r.ShortID != "ab" || r.Flow != "xtls-rprx-vision" {
		t.Errorf("reality: %+v", r)
	}
	if _, err := ParseLink("vless://" + testUUID + "@h.example:443?security=reality&sni=x.example"); err == nil {
		t.Error("reality without a public key must be refused")
	}
}

func TestParseLinkRejects(t *testing.T) {
	for name, l := range map[string]string{
		"no scheme":    "example.com:443",
		"vmess":        "vmess://abc",
		"unknown":      "foo://x",
		"no id":        "vless://@h.example:443?security=tls",
		"no port":      "vless://" + testUUID + "@h.example?security=tls",
		"ws":           "vless://" + testUUID + "@h.example:443?security=tls&type=ws",
		"header":       "vless://" + testUUID + "@h.example:443?headerType=http",
		"bad flow":     "vless://" + testUUID + "@h.example:443?flow=nope",
		"bad pin":      "vless://" + testUUID + "@h.example:443?security=tls&pcs=abc",
		"pin on plain": "vless://" + testUUID + "@h.example:443?security=none&pcs=" + goodPin,
	} {
		if _, err := ParseLink(l); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// A secret in a link must never reach an error message, because errors end up in logs and the tray.
func TestErrorsDoNotLeakTheID(t *testing.T) {
	secret := "SECRET-ID-VALUE-1234"
	for _, l := range []string{
		"vless://" + secret + "@h.example:notaport?security=tls",
		"vless://" + secret + "@h.example:443?security=tls&type=ws",
		"vless://" + secret + "@h.exa mple:443",
		"vless://" + secret + "@%zz:443",
	} {
		_, err := ParseLink(l)
		if err == nil {
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error leaks the id: %v", err)
		}
	}
}

func TestStringHasNoSecret(t *testing.T) {
	p, _ := ParseLink(sniLink)
	for _, s := range []string{p.String(), strings.TrimSpace(sprint(p)), sprint(&p)} {
		if strings.Contains(s, testUUID) {
			t.Errorf("profile printed its id: %s", s)
		}
	}
}

func TestNormalizePins(t *testing.T) {
	got, err := NormalizePins(strings.ToUpper(goodPin) + ", " + goodPin)
	if err != nil || len(got) != 2 || got[0] != goodPin || got[1] != goodPin {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"zz", goodPin[:63], goodPin + "0", "AAAA="} {
		if _, err := NormalizePins(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func FuzzParseLink(f *testing.F) {
	f.Add(sniLink)
	f.Add("vless://" + testUUID + "@[::1]:1?security=reality&sni=a&pbk=k&fp=chrome")
	f.Add("vless://x@y:1?pcs=,&alpn=,,")
	f.Fuzz(func(t *testing.T, l string) {
		p, err := ParseLink(l)
		if err != nil {
			return
		}
		if err := p.Validate(); err != nil {
			t.Fatalf("ParseLink returned a profile that does not validate: %v", err)
		}
	})
}
