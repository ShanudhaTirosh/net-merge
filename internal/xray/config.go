package xray

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Options are the per-instance settings the manager owns.
type Options struct {
	// Interface binds the outbound's sockets to this adapter (sockopt.interface, supported by Xray
	// on Linux, macOS and Windows). SendThrough binds to the adapter's IP address instead. At least
	// one is required: an outbound bound to neither would follow the TUN's routes back into
	// net-merge and loop.
	Interface   string
	SendThrough string

	// ServerAddr replaces the profile's server host in the outbound, typically with an address the
	// manager resolved through the adapter itself, so Xray's own DNS never runs. The TLS server
	// name still comes from the profile.
	ServerAddr string

	// ListenPort, User and Pass describe the SOCKS5 inbound on 127.0.0.1. Credentials are required
	// so that other users on the machine cannot use the port.
	ListenPort int
	User, Pass string

	LogLevel string // default "warning"

	// LegacyVNext writes the VLESS outbound in the older "vnext" shape. Current Xray documents the
	// flat shape; the manager retries with this one if `xray run -test` rejects the flat one.
	LegacyVNext bool
}

// BuildConfig returns the Xray JSON for one instance. It never contains allowInsecure.
func BuildConfig(p Profile, o Options) ([]byte, error) {
	if err := p.Ready(); err != nil {
		return nil, err
	}
	if o.Interface == "" && o.SendThrough == "" {
		return nil, errors.New("refusing to build a config that is not bound to an adapter: it would loop into the TUN")
	}
	if o.ListenPort < 1 || o.ListenPort > 65535 {
		return nil, fmt.Errorf("listen port %d is out of range", o.ListenPort)
	}
	if o.User == "" || o.Pass == "" {
		return nil, errors.New("the SOCKS inbound needs credentials")
	}
	level := o.LogLevel
	if level == "" {
		level = "warning"
	}
	addr := p.Server
	if o.ServerAddr != "" {
		addr = o.ServerAddr
	}

	user := map[string]any{"id": p.UUID, "encryption": orDefault(p.Encryption, "none")}
	if p.Flow != "" {
		user["flow"] = p.Flow
	}
	var vless map[string]any
	if o.LegacyVNext {
		vless = map[string]any{"vnext": []any{map[string]any{"address": addr, "port": p.Port, "users": []any{user}}}}
	} else {
		vless = map[string]any{"address": addr, "port": p.Port, "id": p.UUID, "encryption": user["encryption"]}
		if p.Flow != "" {
			vless["flow"] = p.Flow
		}
	}

	stream := map[string]any{"network": p.Network, "security": p.Security}
	switch p.Security {
	case "tls":
		tls := map[string]any{"serverName": p.SNI}
		if len(p.ALPN) > 0 {
			tls["alpn"] = p.ALPN
		}
		if p.Fingerprint != "" {
			tls["fingerprint"] = p.Fingerprint
		}
		// A comma-separated string: Xray-core rejects arrays and base64 here.
		if len(p.PinnedPeerCertSHA256) > 0 {
			tls["pinnedPeerCertSha256"] = strings.Join(p.PinnedPeerCertSHA256, ",")
		}
		if p.VerifyPeerCertByName != "" {
			tls["verifyPeerCertByName"] = p.VerifyPeerCertByName
		}
		stream["tlsSettings"] = tls
	case "reality":
		stream["realitySettings"] = map[string]any{
			"serverName":  p.SNI,
			"fingerprint": p.Fingerprint,
			"publicKey":   p.PublicKey,
			"shortId":     p.ShortID,
			"spiderX":     p.SpiderX,
		}
	}
	if o.Interface != "" {
		stream["sockopt"] = map[string]any{"interface": o.Interface}
	}

	out := map[string]any{
		"tag":            "proxy",
		"protocol":       "vless",
		"settings":       vless,
		"streamSettings": stream,
		"mux":            map[string]any{"enabled": p.Mux},
	}
	if o.SendThrough != "" {
		out["sendThrough"] = o.SendThrough
	}

	cfg := map[string]any{
		"log": map[string]any{"loglevel": level},
		"inbounds": []any{map[string]any{
			"tag":      "in",
			"listen":   "127.0.0.1",
			"port":     o.ListenPort,
			"protocol": "socks",
			"settings": map[string]any{
				"auth":     "password",
				"accounts": []any{map[string]any{"user": o.User, "pass": o.Pass}},
				"udp":      true,
				"ip":       "127.0.0.1",
			},
		}},
		"outbounds": []any{out},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
