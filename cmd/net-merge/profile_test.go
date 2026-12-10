package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"net-merge/internal/state"
)

const pid = "11111111-2222-3333-4444-555555555555"

func run(t *testing.T, dir, stdin string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := runProfile(args, dir, &out, strings.NewReader(stdin))
	return out.String(), err
}

func mustRun(t *testing.T, dir, stdin string, args ...string) string {
	t.Helper()
	out, err := run(t, dir, stdin, args...)
	if err != nil {
		t.Fatalf("profile %v: %v\n%s", args, err, out)
	}
	return out
}

func idFrom(t *testing.T, addOut string) string {
	t.Helper()
	i := strings.Index(addOut, "(id ")
	if i < 0 {
		t.Fatalf("no id in %q", addOut)
	}
	return strings.TrimSuffix(strings.SplitN(addOut[i+4:], ")", 2)[0], "")
}

// The whole story for a link that asks to skip verification, against a server whose certificate
// does not match the SNI.
func TestProfileAllowInsecureLinkNeedsAPinThenWorks(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	want := sha256.Sum256(srv.Certificate().Raw)
	dir := t.TempDir()

	link := fmt.Sprintf("vless://%s@%s?security=tls&sni=zoom.us&allowInsecure=1&encryption=none", pid, srv.Listener.Addr().String())
	add := mustRun(t, dir, "", "add", "-name", "test link", link)
	id := idFrom(t, add)
	if !strings.Contains(add, "profile pin "+id) {
		t.Errorf("add should tell the user to pin:\n%s", add)
	}
	if strings.Contains(add, pid) {
		t.Errorf("the id leaked into the output:\n%s", add)
	}
	if list := mustRun(t, dir, "", "list"); !strings.Contains(list, "NEEDS PIN") {
		t.Errorf("an unpinned allowInsecure profile must be flagged:\n%s", list)
	}

	// Declined: nothing is pinned.
	if _, err := run(t, dir, "n\n", "pin", id); err == nil {
		t.Fatal("declining must not pin")
	}
	if p, _ := state.LoadProfiles(dir); len(p.Profiles[0].PinnedPeerCertSHA256) != 0 {
		t.Fatal("pinned although the user said no")
	}

	// Accepted.
	out := mustRun(t, dir, "y\n", "pin", id)
	if !strings.Contains(out, hex.EncodeToString(want[:])) {
		t.Errorf("the fingerprint was not shown for review:\n%s", out)
	}
	p, _ := state.LoadProfiles(dir)
	pr := p.Profiles[0]
	if len(pr.PinnedPeerCertSHA256) != 1 || pr.PinnedPeerCertSHA256[0] != hex.EncodeToString(want[:]) {
		t.Fatalf("pin = %v", pr.PinnedPeerCertSHA256)
	}
	if err := pr.Ready(); err != nil {
		t.Errorf("the profile should be startable now: %v", err)
	}
	if list := mustRun(t, dir, "", "list"); strings.Contains(list, "NEEDS PIN") || !strings.Contains(list, "pinned (") {
		t.Errorf("list after pinning:\n%s", list)
	}
}

func TestProfileAssignModeAndRemove(t *testing.T) {
	dir := t.TempDir()
	id := idFrom(t, mustRun(t, dir, "", "add", fmt.Sprintf("vless://%s@h.example:443?security=tls", pid)))
	mustRun(t, dir, "", "assign", "Wi-Fi", id, "-instances", "2")
	mustRun(t, dir, "", "assign", "-instances", "3", "Ethernet", id) // flags before or after
	mustRun(t, dir, "", "default", id)
	out := mustRun(t, dir, "", "mode", "tunnel")
	if strings.Contains(out, "nothing will be tunnelled") {
		t.Errorf("a default profile is set, the warning is wrong:\n%s", out)
	}
	p, _ := state.LoadProfiles(dir)
	if p.Mode != state.ModeTunnel || p.Assignments["Wi-Fi"].Instances != 2 || p.Assignments["Ethernet"].Instances != 3 || p.DefaultProfile != id {
		t.Fatalf("saved state wrong: %+v", p)
	}
	list := mustRun(t, dir, "", "list")
	for _, want := range []string{"mode: tunnel", "[default]", "Wi-Fi", "x2", "x3"} {
		if !strings.Contains(list, want) {
			t.Errorf("list is missing %q:\n%s", want, list)
		}
	}
	mustRun(t, dir, "", "unassign", "Wi-Fi")
	mustRun(t, dir, "", "rm", id)
	p, _ = state.LoadProfiles(dir)
	if len(p.Profiles) != 0 || len(p.Assignments) != 0 || p.DefaultProfile != "" {
		t.Errorf("remove left things behind: %+v", p)
	}
}

func TestProfileErrors(t *testing.T) {
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"no args":           {},
		"unknown":           {"frobnicate"},
		"add without link":  {"add"},
		"bad link":          {"add", "http://example.com"},
		"unsupported":       {"add", "vmess://abc"},
		"bad mode":          {"mode", "sideways"},
		"assign missing id": {"assign", "Wi-Fi", "nope"},
		"rm missing":        {"rm", "nope"},
		"pin missing":       {"pin", "nope"},
		"zero instances":    {"assign", "-instances", "0", "a", "b"},
	} {
		if _, err := run(t, dir, "", args...); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestProfileFileIsPrivateAndNoSecretInErrors(t *testing.T) {
	dir := t.TempDir()
	mustRun(t, dir, "", "add", fmt.Sprintf("vless://%s@h.example:443?security=tls", pid))
	st, err := os.Stat(state.ProfilesPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("profiles.json is readable by others: %v", st.Mode().Perm())
	}
	_, err = run(t, dir, "", "add", "vless://"+pid+"@h.example:notaport?security=tls")
	if err == nil || strings.Contains(err.Error(), pid) {
		t.Errorf("error must exist and not contain the id: %v", err)
	}
}

func TestProfileModeWarnsWhenNothingIsTunnelled(t *testing.T) {
	dir := t.TempDir()
	if out := mustRun(t, dir, "", "mode", "tunnel"); !strings.Contains(out, "nothing will be tunnelled") {
		t.Errorf("tunnel mode with no profile should say so:\n%s", out)
	}
}
