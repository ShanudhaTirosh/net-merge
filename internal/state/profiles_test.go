package state

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"net-merge/internal/xray"
)

func testProfile(t *testing.T) xray.Profile {
	t.Helper()
	p, err := xray.ParseLink("vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&sni=h.example")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProfilesMissingFileIsEmpty(t *testing.T) {
	p, err := LoadProfiles(t.TempDir())
	if err != nil || len(p.Profiles) != 0 || p.Mode != "" {
		t.Fatalf("%+v %v", p, err)
	}
	if _, _, ok := p.For("Wi-Fi"); ok {
		t.Error("with no profiles nothing is tunnelled")
	}
}

func TestProfilesRoundTripAndPermissions(t *testing.T) {
	dir := t.TempDir()
	var p Profiles
	id, err := p.Add(testProfile(t))
	if err != nil {
		t.Fatal(err)
	}
	p.Mode = ModeTunnel
	p.DefaultProfile = id
	if err := p.Assign("Ethernet", id, 2); err != nil {
		t.Fatal(err)
	}
	if err := SaveProfiles(dir, p); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(ProfilesPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("profiles.json mode %v, want 0600: it holds secrets", st.Mode().Perm())
		}
	}
	if _, err := os.Stat(ProfilesPath(dir) + ".tmp"); err == nil {
		t.Error("temp file left behind")
	}
	got, err := LoadProfiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Profiles) != 1 || got.Profiles[0].UUID != p.Profiles[0].UUID || got.Mode != ModeTunnel {
		t.Fatalf("round trip lost data: %+v", got)
	}
	pr, n, ok := got.For("Ethernet")
	if !ok || n != 2 || pr.ID != id {
		t.Errorf("Ethernet: %v %d %v", pr.ID, n, ok)
	}
	// An adapter with no entry uses the default profile with one instance.
	if _, n, ok := got.For("Wi-Fi"); !ok || n != 1 {
		t.Errorf("Wi-Fi: %d %v", n, ok)
	}
}

func TestProfilesModes(t *testing.T) {
	var p Profiles
	id, _ := p.Add(testProfile(t))
	p.Assign("a", id, 0)
	if _, _, ok := p.For("a"); ok {
		t.Error("direct mode (the default) must not tunnel anything")
	}
	p.Mode = ModeMixed
	if _, _, ok := p.For("a"); !ok {
		t.Error("mixed: an assigned adapter is tunnelled")
	}
	if _, _, ok := p.For("b"); ok {
		t.Error("mixed: an adapter with no assignment and no default goes direct")
	}
}

func TestProfilesRemoveClearsAssignments(t *testing.T) {
	var p Profiles
	id, _ := p.Add(testProfile(t))
	p.Assign("a", id, 1)
	p.DefaultProfile = id
	if !p.Remove(id) {
		t.Fatal("not removed")
	}
	if len(p.Assignments) != 0 || p.DefaultProfile != "" || len(p.Profiles) != 0 {
		t.Errorf("leftovers: %+v", p)
	}
	if err := p.Assign("a", "nope", 1); err == nil {
		t.Error("assigning a missing profile must fail")
	}
}

func TestProfilesDamagedFileDoesNotLeakContent(t *testing.T) {
	dir := t.TempDir()
	secret := "SECRET-UUID-1234"
	os.WriteFile(filepath.Join(dir, "profiles.json"), []byte(`{"profiles":[{"uuid":"`+secret+`" BROKEN`), 0o600)
	_, err := LoadProfiles(dir)
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error leaks file content: %v", err)
	}
	if !strings.Contains(err.Error(), "syntax error at byte") {
		t.Errorf("error should say where the file is wrong: %v", err)
	}
}

func TestProfilesRejectsNewerVersionAndInvalid(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "profiles.json"), []byte(`{"version":99,"profiles":[]}`), 0o600)
	if _, err := LoadProfiles(dir); err == nil {
		t.Error("a file from a newer version must be refused, not silently overwritten")
	}
	var p Profiles
	if _, err := p.Add(xray.Profile{Protocol: "vless"}); err == nil {
		t.Error("an invalid profile must be refused")
	}
}
