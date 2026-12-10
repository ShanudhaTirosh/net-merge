package tray

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"net-merge/internal/nics"
	"net-merge/internal/state"
	"net-merge/internal/xray"
)

const maxTrayProfiles = 10

var instancePresets = []int{1, 2, 3, 4, 6, 8}

func mutateProfiles(dir string, fn func(*state.Profiles) error) (state.Profiles, error) {
	p, err := state.LoadProfiles(dir)
	if err != nil {
		return state.Profiles{}, err
	}
	if err := fn(&p); err != nil {
		return state.Profiles{}, err
	}
	if err := state.Prepare(dir); err != nil {
		return state.Profiles{}, err
	}
	if err := state.SaveProfiles(dir, p); err != nil {
		return state.Profiles{}, err
	}
	return p, nil
}

func addProfileLink(dir, link, name string) (xray.Profile, state.Profiles, error) {
	link = strings.TrimSpace(link)
	if link == "" {
		return xray.Profile{}, state.Profiles{}, errors.New("enter or copy a vless:// link first")
	}
	pr, err := xray.ParseLink(link)
	if err != nil {
		return xray.Profile{}, state.Profiles{}, err
	}
	if name = strings.TrimSpace(name); name != "" {
		pr.Name = name
	}
	var added xray.Profile
	p, err := mutateProfiles(dir, func(p *state.Profiles) error {
		id, err := p.Add(pr)
		if err != nil {
			return err
		}
		pr.ID = id
		added = pr
		return nil
	})
	return added, p, err
}

func setTunnelMode(dir, mode string) (state.Profiles, error) {
	switch mode {
	case state.ModeDirect, state.ModeTunnel, state.ModeMixed:
	default:
		return state.Profiles{}, fmt.Errorf("invalid tunnel mode %q", mode)
	}
	return mutateProfiles(dir, func(p *state.Profiles) error {
		p.Mode = mode
		return nil
	})
}

func setDefaultProfile(dir, id string) (state.Profiles, error) {
	return mutateProfiles(dir, func(p *state.Profiles) error {
		if id == "" {
			p.DefaultProfile = ""
			return nil
		}
		if _, ok := p.Get(id); !ok {
			return fmt.Errorf("no profile with id %s", id)
		}
		p.DefaultProfile = id
		return nil
	})
}

func assignAdapterProfile(dir, adapter, id string) (state.Profiles, error) {
	if adapter == "" {
		return state.Profiles{}, errors.New("no adapter selected")
	}
	return mutateProfiles(dir, func(p *state.Profiles) error {
		if id == "" {
			delete(p.Assignments, adapter)
			return nil
		}
		n := 1
		if a, ok := p.Assignments[adapter]; ok && a.Instances > 0 {
			n = a.Instances
		}
		return p.Assign(adapter, id, n)
	})
}

func setAdapterInstances(dir, adapter string, instances int) (state.Profiles, error) {
	if adapter == "" {
		return state.Profiles{}, errors.New("no adapter selected")
	}
	return mutateProfiles(dir, func(p *state.Profiles) error {
		id := p.DefaultProfile
		if a, ok := p.Assignments[adapter]; ok {
			id = a.Profile
		}
		if id == "" {
			return errors.New("assign a profile to this adapter (or set All Adapters Profile) first")
		}
		return p.Assign(adapter, id, instances)
	})
}

func removeProfile(dir, id string) (state.Profiles, error) {
	return mutateProfiles(dir, func(p *state.Profiles) error {
		if !p.Remove(id) {
			return fmt.Errorf("no profile with id %s", id)
		}
		return nil
	})
}

func applyPinnedCert(dir, id, sha256Hex string) (state.Profiles, error) {
	return mutateProfiles(dir, func(p *state.Profiles) error {
		pr, ok := p.Get(id)
		if !ok {
			return fmt.Errorf("no profile with id %s", id)
		}
		pr.PinnedPeerCertSHA256 = []string{sha256Hex}
		pr.NeedsPin = false
		return p.Update(pr)
	})
}

func fetchProfileCerts(ctx context.Context, pr xray.Profile, adapterName string, adapters []nics.Nic) ([]xray.CertInfo, error) {
	if pr.Security != "tls" {
		return nil, fmt.Errorf("profile %s uses %s, not tls: no certificate to pin", pr.Name, pr.Security)
	}
	var dial xray.DialFunc
	if adapterName != "" {
		var found *nics.Nic
		for i := range adapters {
			if adapters[i].Name == adapterName {
				found = &adapters[i]
				break
			}
		}
		if found == nil {
			return nil, fmt.Errorf("adapter %q is not currently available", adapterName)
		}
		n := *found
		dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
			d := net.Dialer{
				LocalAddr: &net.UDPAddr{IP: n.IP}, // replaced below for TCP
				Timeout:   10 * time.Second,
			}
			d.LocalAddr = &net.TCPAddr{IP: n.IP}
			d.Control = nics.ForceEgress(n.Index, false)
			return d.DialContext(ctx, "tcp4", addr)
		}
	}
	addr := net.JoinHostPort(pr.Server, strconv.Itoa(pr.Port))
	return xray.FetchCertificates(ctx, dial, addr, pr.SNI, pr.ALPN)
}

func profileDisplayName(pr xray.Profile) string {
	name := strings.TrimSpace(pr.Name)
	if name == "" {
		name = fmt.Sprintf("%s:%d", pr.Server, pr.Port)
	}
	return shorten(name, 34)
}

func profileMenuTitle(pr xray.Profile, isDefault bool) string {
	title := profileDisplayName(pr)
	switch {
	case pr.NeedsPin:
		title += " [NEEDS PIN]"
	case isDefault:
		title += " [Default]"
	}
	return title
}

func profileInfoLine(pr xray.Profile) string {
	trust := "CA-verified"
	switch {
	case pr.Security != "tls":
		trust = pr.Security
	case len(pr.PinnedPeerCertSHA256) > 0:
		pin := pr.PinnedPeerCertSHA256[0]
		if len(pin) > 12 {
			pin = pin[:12] + "…"
		}
		trust = "pinned " + pin
	case pr.NeedsPin:
		trust = "NEEDS PIN"
	}
	sni := pr.SNI
	if sni == "" {
		sni = "-"
	}
	return shorten(fmt.Sprintf("%s:%d · sni %s · %s", pr.Server, pr.Port, sni, trust), 64)
}

func tunnelModeLabel(mode string) string {
	switch mode {
	case state.ModeTunnel:
		return "Tunnel (All)"
	case state.ModeMixed:
		return "Mixed"
	default:
		return "Direct"
	}
}

func adapterTunnelSummary(adapter string, p state.Profiles, statuses []xray.Status, failures map[string]error) string {
	pr, count, want := p.For(adapter)
	if !want {
		if p.Mode == state.ModeTunnel {
			return "Tunnel: No profile (blocked)"
		}
		return "Tunnel: Direct"
	}
	if err, failed := failures[adapter]; failed && err != nil {
		return "Tunnel: Error - " + shorten(err.Error(), 42)
	}
	up, total, restarts := 0, 0, 0
	lastState := ""
	for _, s := range statuses {
		if s.Adapter == adapter {
			total++
			restarts += s.Restarts
			if s.State == xray.StateUp {
				up++
			}
			lastState = string(s.State)
		}
	}
	if total == 0 {
		return fmt.Sprintf("Tunnel: Waiting (%s x%d)", shorten(profileDisplayName(pr), 20), max(count, 1))
	}
	if up == total {
		return fmt.Sprintf("Tunnel: up (%d/%d, %s)", up, total, shorten(profileDisplayName(pr), 18))
	}
	if up > 0 {
		return fmt.Sprintf("Tunnel: %d/%d up (%s, %d restarts)", up, total, lastState, restarts)
	}
	return fmt.Sprintf("Tunnel: %s (%d restarts)", lastState, restarts)
}
