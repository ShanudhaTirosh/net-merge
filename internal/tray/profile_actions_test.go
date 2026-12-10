package tray

import (
	"fmt"
	"strings"
	"testing"

	"net-merge/internal/state"
	"net-merge/internal/xray"
)

const testUUID = "11111111-2222-3333-4444-555555555555"

func TestProfileActionsRoundTripAndRedaction(t *testing.T) {
	dir := t.TempDir()
	link := fmt.Sprintf("vless://%s@example.com:443?security=tls&sni=cdn.example.com&allowInsecure=1#My%%20Node", testUUID)

	added, p, err := addProfileLink(dir, link, "Custom Name")
	if err != nil {
		t.Fatalf("addProfileLink: %v", err)
	}
	if added.ID == "" || added.Name != "Custom Name" || !added.NeedsPin {
		t.Fatalf("unexpected profile: %+v", added)
	}
	if got := profileInfoLine(added); strings.Contains(got, testUUID) || !strings.Contains(got, "NEEDS PIN") {
		t.Fatalf("bad info line: %q", got)
	}

	// Set instances before explicit assignment should fail without a default profile.
	if _, err := setAdapterInstances(dir, "Wi-Fi", 3); err == nil {
		t.Fatal("expected error setting instances with no profile")
	}

	// Set as default for all adapters, then override instance count for Wi-Fi.
	p, err = setDefaultProfile(dir, added.ID)
	if err != nil {
		t.Fatalf("setDefaultProfile: %v", err)
	}
	if p.DefaultProfile != added.ID {
		t.Fatalf("DefaultProfile = %q, want %q", p.DefaultProfile, added.ID)
	}

	p, err = setAdapterInstances(dir, "Wi-Fi", 4)
	if err != nil {
		t.Fatalf("setAdapterInstances: %v", err)
	}
	if a := p.Assignments["Wi-Fi"]; a.Profile != added.ID || a.Instances != 4 {
		t.Fatalf("Wi-Fi assignment = %+v", a)
	}

	p, err = setTunnelMode(dir, state.ModeTunnel)
	if err != nil {
		t.Fatalf("setTunnelMode: %v", err)
	}
	if p.Mode != state.ModeTunnel {
		t.Fatalf("Mode = %q", p.Mode)
	}

	// Pin certificate clears NeedsPin.
	p, err = applyPinnedCert(dir, added.ID, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("applyPinnedCert: %v", err)
	}
	if pr, ok := p.Get(added.ID); !ok || pr.NeedsPin || len(pr.PinnedPeerCertSHA256) != 1 {
		t.Fatalf("pinned profile = %+v, ok=%v", pr, ok)
	}

	// Unassign and remove.
	p, err = assignAdapterProfile(dir, "Wi-Fi", "")
	if err != nil {
		t.Fatalf("unassign: %v", err)
	}
	if _, ok := p.Assignments["Wi-Fi"]; ok {
		t.Fatal("Wi-Fi assignment should be cleared")
	}
	p, err = removeProfile(dir, added.ID)
	if err != nil {
		t.Fatalf("removeProfile: %v", err)
	}
	if len(p.Profiles) != 0 || p.DefaultProfile != "" {
		t.Fatalf("remove left state: %+v", p)
	}

	// Secret must not leak in parse errors.
	if _, _, err := addProfileLink(dir, "vless://"+testUUID+"@example.com:badport", ""); err == nil || strings.Contains(err.Error(), testUUID) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestAdapterTunnelSummary(t *testing.T) {
	p := state.Profiles{
		Mode:           state.ModeTunnel,
		DefaultProfile: "p1",
		Profiles:       []xray.Profile{{ID: "p1", Name: "Singapore", Server: "sg.example.com", Port: 443}},
	}
	got := adapterTunnelSummary("Wi-Fi", p, []xray.Status{{Adapter: "Wi-Fi", State: xray.StateUp}}, nil)
	if !strings.Contains(got, "up (1/1") {
		t.Fatalf("got %q", got)
	}
	p.Mode = state.ModeDirect
	if got := adapterTunnelSummary("Wi-Fi", p, nil, nil); got != "Tunnel: Direct" {
		t.Fatalf("direct got %q", got)
	}
}
