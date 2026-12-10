package xray

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// PinnedVersion is the Xray-core release net-merge downloads. It must be at least v26.11.9: Xray
// removed allowInsecure in 2026, and releases before the fix for GHSA-5wf9-h793-w73c (pinning a CA
// certificate with an empty server name) must not be used.
const PinnedVersion = "v26.11.9"

// Asset is one downloadable build and the SHA-256 of its zip. The sums were copied from the
// release's .dgst files and checked against the downloaded zips when this version was pinned.
type Asset struct {
	Name   string
	SHA256 string
}

// PinnedAssets maps "GOOS/GOARCH" to the build for it.
var PinnedAssets = map[string]Asset{
	"linux/amd64":   {"Xray-linux-64.zip", "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"},
	"linux/arm64":   {"Xray-linux-arm64-v8a.zip", "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be"},
	"windows/amd64": {"Xray-windows-64.zip", "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d"},
	"windows/arm64": {"Xray-windows-arm64-v8a.zip", "9fdd48ff890e54ffdc37f92df9037c940fe4d4f914755b70cc644b97e9678a83"},
	"darwin/amd64":  {"Xray-macos-64.zip", "488963e676e06f5e48547f9dd38116aaca8de4234959b4272ae8f284e658dfd0"},
	"darwin/arm64":  {"Xray-macos-arm64-v8a.zip", "233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26"},
}

const (
	maxZip    = 64 << 20  // the real zips are about 16 MB
	maxBinary = 128 << 20 // and the binary about 40 MB
)

// Fetcher downloads and installs the pinned Xray build. The zero value uses the real release URL
// and the running platform.
type Fetcher struct {
	Client  *http.Client
	BaseURL string           // default https://github.com/XTLS/Xray-core/releases/download/<version>/
	Assets  map[string]Asset // default PinnedAssets
	GOOS    string           // default runtime.GOOS
	GOARCH  string
}

func (f *Fetcher) platform() (goos, goarch string) {
	goos, goarch = f.GOOS, f.GOARCH
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	return
}

// BinaryName is the executable's file name on the platform.
func BinaryName(goos string) string {
	if goos == "windows" {
		return "xray.exe"
	}
	return "xray"
}

// EnsureBinary returns the path of the pinned Xray binary under dir, downloading it first if needed.
// The zip is checked against its pinned SHA-256 before anything is extracted, and an installed
// binary is checked again on every call, so a binary that was replaced on disk is fetched afresh
// instead of being run.
func (f *Fetcher) EnsureBinary(ctx context.Context, dir string) (string, error) {
	goos, goarch := f.platform()
	assets := f.Assets
	if assets == nil {
		assets = PinnedAssets
	}
	asset, ok := assets[goos+"/"+goarch]
	if !ok {
		return "", fmt.Errorf("no pinned Xray build for %s/%s: install xray yourself and point net-merge at it", goos, goarch)
	}
	bin := BinaryName(goos)
	installDir := filepath.Join(dir, "xray-"+PinnedVersion)
	path := filepath.Join(installDir, bin)
	sumFile := path + ".sha256"

	if installedOK(path, sumFile) {
		return path, nil
	}
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		return "", err
	}

	base := f.BaseURL
	if base == "" {
		base = "https://github.com/XTLS/Xray-core/releases/download/" + PinnedVersion + "/"
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	client := f.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+asset.Name, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("downloading Xray: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("downloading %s: HTTP %d", asset.Name, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxZip+1))
	if err != nil {
		return "", fmt.Errorf("downloading Xray: %w", err)
	}
	if len(data) > maxZip {
		return "", errors.New("the Xray download is larger than expected")
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != strings.ToLower(asset.SHA256) {
		return "", fmt.Errorf("the downloaded %s does not match the pinned checksum (got %s…): not installing it", asset.Name, got[:16])
	}

	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", asset.Name, err)
	}
	var entry *zip.File
	for _, zf := range zr.File {
		if zf.Name == bin { // the release has it at the top level; anything else is not trusted
			entry = zf
			break
		}
	}
	if entry == nil {
		return "", fmt.Errorf("%s does not contain %s", asset.Name, bin)
	}
	rc, err := entry.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	tmp := path + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(rc, maxBinary+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxBinary {
		err = errors.New("the Xray binary is larger than expected")
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	if err := os.WriteFile(sumFile, []byte(hex.EncodeToString(h.Sum(nil))+"\n"), 0o644); err != nil {
		os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return path, nil
}

// installedOK reports whether path exists and still has the hash recorded when it was installed.
func installedOK(path, sumFile string) bool {
	want, err := os.ReadFile(sumFile)
	if err != nil {
		return false
	}
	fh, err := os.Open(path)
	if err != nil {
		return false
	}
	defer fh.Close()
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return false
	}
	return strings.TrimSpace(string(want)) == hex.EncodeToString(h.Sum(nil))
}
