package xray

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func pinnedProfile(t *testing.T) Profile {
	t.Helper()
	p, err := ParseLink(sniLink)
	if err != nil {
		t.Fatal(err)
	}
	p.PinnedPeerCertSHA256 = []string{goodPin}
	return p
}

func opts() Options {
	return Options{Interface: "Wi-Fi", ListenPort: 10801, User: "u", Pass: "p"}
}

func build(t *testing.T, p Profile, o Options) (map[string]any, string) {
	t.Helper()
	b, err := BuildConfig(p, o)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	return m, string(b)
}

func dig(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, k := range path {
		switch k := k.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("at %q: not an object", k)
			}
			v = m[k]
		case int:
			a, ok := v.([]any)
			if !ok || k >= len(a) {
				t.Fatalf("at [%d]: not an array of that size", k)
			}
			v = a[k]
		}
	}
	return v
}

func TestConfigShape(t *testing.T) {
	m, raw := build(t, pinnedProfile(t), opts())

	if strings.Contains(strings.ToLower(raw), "allowinsecure") {
		t.Fatal("config contains allowInsecure; Xray-core refuses the whole file")
	}
	in := dig(t, m, "inbounds", 0)
	if dig(t, in, "listen") != "127.0.0.1" || dig(t, in, "protocol") != "socks" || dig(t, in, "port") != float64(10801) {
		t.Errorf("inbound: %v", in)
	}
	if dig(t, in, "settings", "auth") != "password" || dig(t, in, "settings", "udp") != true {
		t.Errorf("inbound settings: %v", dig(t, in, "settings"))
	}
	out := dig(t, m, "outbounds", 0)
	if dig(t, out, "settings", "address") != "sg7.n-x-p.store" || dig(t, out, "settings", "id") != testUUID {
		t.Errorf("outbound settings: %v", dig(t, out, "settings"))
	}
	if dig(t, out, "streamSettings", "sockopt", "interface") != "Wi-Fi" {
		t.Errorf("outbound is not bound to the adapter: %v", dig(t, out, "streamSettings"))
	}
	tls := dig(t, out, "streamSettings", "tlsSettings")
	if dig(t, tls, "serverName") != "zoom.us" || dig(t, tls, "fingerprint") != "chrome" {
		t.Errorf("tlsSettings: %v", tls)
	}
	// A string, not an array, and the verification name is always present (GHSA-5wf9-h793-w73c).
	if dig(t, tls, "pinnedPeerCertSha256") != goodPin {
		t.Errorf("pin: %v", dig(t, tls, "pinnedPeerCertSha256"))
	}
	if dig(t, out, "mux", "enabled") != false {
		t.Error("mux must be off by default")
	}
}

func TestConfigMultiplePinsAreCommaSeparated(t *testing.T) {
	p := pinnedProfile(t)
	other := strings.Repeat("ab", 32)
	p.PinnedPeerCertSHA256 = []string{goodPin, other}
	m, _ := build(t, p, opts())
	got := dig(t, m, "outbounds", 0, "streamSettings", "tlsSettings", "pinnedPeerCertSha256")
	if got != goodPin+","+other {
		t.Errorf("got %v", got)
	}
}

func TestConfigServerAddrOverrideKeepsServerName(t *testing.T) {
	o := opts()
	o.ServerAddr = "203.0.113.9"
	m, _ := build(t, pinnedProfile(t), o)
	if dig(t, m, "outbounds", 0, "settings", "address") != "203.0.113.9" {
		t.Error("address not overridden")
	}
	if dig(t, m, "outbounds", 0, "streamSettings", "tlsSettings", "serverName") != "zoom.us" {
		t.Error("serverName must still come from the profile")
	}
}

func TestConfigLegacyVNextAndSendThrough(t *testing.T) {
	o := Options{SendThrough: "192.168.1.20", ListenPort: 10802, User: "u", Pass: "p", LegacyVNext: true}
	m, _ := build(t, pinnedProfile(t), o)
	if dig(t, m, "outbounds", 0, "settings", "vnext", 0, "users", 0, "id") != testUUID {
		t.Error("vnext shape wrong")
	}
	if dig(t, m, "outbounds", 0, "sendThrough") != "192.168.1.20" {
		t.Error("sendThrough missing")
	}
}

func TestConfigRefusals(t *testing.T) {
	good := pinnedProfile(t)
	cases := map[string]func() (Profile, Options){
		"unbound adapter would loop into the TUN": func() (Profile, Options) { o := opts(); o.Interface = ""; return good, o },
		"no credentials": func() (Profile, Options) { o := opts(); o.Pass = ""; return good, o },
		"bad port":       func() (Profile, Options) { o := opts(); o.ListenPort = 0; return good, o },
	}
	for name, mk := range cases {
		p, o := mk()
		if _, err := BuildConfig(p, o); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// A profile that skipped verification and was never pinned must not produce a config at all.
	unpinned, _ := ParseLink(sniLink)
	if _, err := BuildConfig(unpinned, opts()); !errors.Is(err, ErrNeedsPin) {
		t.Errorf("unpinned allowInsecure profile: %v", err)
	}
}

func TestConfigReality(t *testing.T) {
	p, err := ParseLink("vless://" + testUUID + "@h.example:443?security=reality&sni=www.example.com&fp=chrome&pbk=PUB&sid=ab&flow=xtls-rprx-vision")
	if err != nil {
		t.Fatal(err)
	}
	m, _ := build(t, p, opts())
	rs := dig(t, m, "outbounds", 0, "streamSettings", "realitySettings")
	if dig(t, rs, "publicKey") != "PUB" || dig(t, rs, "shortId") != "ab" || dig(t, rs, "serverName") != "www.example.com" {
		t.Errorf("reality: %v", rs)
	}
	if dig(t, m, "outbounds", 0, "settings", "flow") != "xtls-rprx-vision" {
		t.Error("flow missing")
	}
}
