package xray

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func makeZip(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, _ := zw.Create(name)
		w.Write([]byte(body))
	}
	zw.Close()
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func fetcherFor(t *testing.T, zipBytes []byte, sum string, hits *atomic.Int32) *Fetcher {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !strings.HasSuffix(r.URL.Path, "/Xray-test.zip") {
			http.NotFound(w, r)
			return
		}
		w.Write(zipBytes)
	}))
	t.Cleanup(srv.Close)
	return &Fetcher{BaseURL: srv.URL, GOOS: "linux", GOARCH: "amd64",
		Assets: map[string]Asset{"linux/amd64": {"Xray-test.zip", sum}}}
}

func TestEnsureBinaryInstallsVerifiesAndReuses(t *testing.T) {
	z, sum := makeZip(t, map[string]string{"xray": "#!fake binary", "geoip.dat": "data"})
	var hits atomic.Int32
	f := fetcherFor(t, z, sum, &hits)
	dir := t.TempDir()

	path, err := f.EnsureBinary(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "#!fake binary" {
		t.Errorf("content %q", b)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(path); st.Mode().Perm()&0o100 == 0 {
			t.Error("binary is not executable")
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), "geoip.dat")); err == nil {
		t.Error("only the binary should be extracted")
	}
	if _, err := f.EnsureBinary(context.Background(), dir); err != nil || hits.Load() != 1 {
		t.Errorf("second call must reuse the install: err=%v downloads=%d", err, hits.Load())
	}

	// A binary replaced on disk is not trusted: it is fetched again.
	os.WriteFile(path, []byte("#!evil"), 0o755)
	path2, err := f.EnsureBinary(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path2); string(b) != "#!fake binary" || hits.Load() != 2 {
		t.Errorf("tampered binary was kept: %q (downloads %d)", b, hits.Load())
	}
}

func TestEnsureBinaryRefusesWrongChecksum(t *testing.T) {
	z, _ := makeZip(t, map[string]string{"xray": "x"})
	var hits atomic.Int32
	f := fetcherFor(t, z, strings.Repeat("0", 64), &hits)
	dir := t.TempDir()
	if _, err := f.EnsureBinary(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "pinned checksum") {
		t.Fatalf("got %v", err)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*", "*")); len(m) != 0 {
		t.Errorf("files left after a refused download: %v", m)
	}
}

func TestEnsureBinaryEdgeCases(t *testing.T) {
	// The zip has no binary, or only one in a subfolder (not trusted).
	for name, files := range map[string]map[string]string{
		"missing":  {"readme": "x"},
		"nested":   {"sub/xray": "x"},
		"traverse": {"../xray": "x"},
	} {
		z, sum := makeZip(t, files)
		var hits atomic.Int32
		if _, err := fetcherFor(t, z, sum, &hits).EnsureBinary(context.Background(), t.TempDir()); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// HTTP errors.
	var hits atomic.Int32
	f := fetcherFor(t, nil, "", &hits)
	f.Assets = map[string]Asset{"linux/amd64": {"Missing.zip", strings.Repeat("0", 64)}}
	if _, err := f.EnsureBinary(context.Background(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("404: %v", err)
	}
	// A platform with no pinned build says so instead of guessing.
	if _, err := (&Fetcher{GOOS: "plan9", GOARCH: "386"}).EnsureBinary(context.Background(), t.TempDir()); err == nil {
		t.Error("unsupported platform must be an error")
	}
}

func TestPinnedAssetsAreWellFormed(t *testing.T) {
	for plat, a := range PinnedAssets {
		if len(a.SHA256) != 64 || strings.ToLower(a.SHA256) != a.SHA256 {
			t.Errorf("%s: bad checksum %q", plat, a.SHA256)
		}
		if !strings.HasSuffix(a.Name, ".zip") {
			t.Errorf("%s: %q", plat, a.Name)
		}
	}
	for _, plat := range []string{"linux/amd64", "linux/arm64", "windows/amd64", "windows/arm64", "darwin/amd64", "darwin/arm64"} {
		if _, ok := PinnedAssets[plat]; !ok {
			t.Errorf("no pinned build for %s", plat)
		}
	}
}

// Downloads the real pinned release and runs it. Opt-in: NETMERGE_NET_TESTS=1.
func TestEnsureBinaryRealDownload(t *testing.T) {
	if os.Getenv("NETMERGE_NET_TESTS") == "" {
		t.Skip("NETMERGE_NET_TESTS is not set")
	}
	path, err := (&Fetcher{}).EnsureBinary(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(path, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.Contains(string(out), strings.TrimPrefix(PinnedVersion, "v")) {
		t.Errorf("version output %q does not mention %s", out, PinnedVersion)
	}
}
