//go:build !windows

package tray

import (
	"errors"

	"net-merge/internal/xray"
)

func readClipboardText() (string, error) {
	return "", errors.New("clipboard import is not available on this OS; use: net-merge profile add <link>")
}

func promptAddLink(string) (string, string, bool, error) {
	return "", "", false, errors.New("interactive link prompt is not available on this OS; use: net-merge profile add <link>")
}

func confirmPinCert(xray.Profile, xray.CertInfo, string) bool {
	return false
}

func showTrayNotice(string, string, bool) {}
