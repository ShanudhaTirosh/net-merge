//go:build windows

package tray

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"net-merge/internal/xray"
)

var (
	dlgKernel32            = windows.NewLazySystemDLL("kernel32.dll")
	dlgGdi32               = windows.NewLazySystemDLL("gdi32.dll")
	dlgDwmapi              = windows.NewLazySystemDLL("dwmapi.dll")
	pGlobalLock            = dlgKernel32.NewProc("GlobalLock")
	pGlobalUnlock          = dlgKernel32.NewProc("GlobalUnlock")
	pGlobalSize            = dlgKernel32.NewProc("GlobalSize")
	pRtlMoveMemory         = dlgKernel32.NewProc("RtlMoveMemory")
	pOpenClipboard         = user32.NewProc("OpenClipboard")
	pCloseClipboard        = user32.NewProc("CloseClipboard")
	pGetClipboardData      = user32.NewProc("GetClipboardData")
	pIsClipboardFormat     = user32.NewProc("IsClipboardFormatAvailable")
	pDestroyWindow         = user32.NewProc("DestroyWindow")
	pShowWindow            = user32.NewProc("ShowWindow")
	pUpdateWindow          = user32.NewProc("UpdateWindow")
	pSetForegroundWindow   = user32.NewProc("SetForegroundWindow")
	pSetFocus              = user32.NewProc("SetFocus")
	pIsDialogMessage       = user32.NewProc("IsDialogMessageW")
	pPostQuitMessage       = user32.NewProc("PostQuitMessage")
	pSendMessage           = user32.NewProc("SendMessageW")
	pGetWindowTextLength   = user32.NewProc("GetWindowTextLengthW")
	pGetWindowText         = user32.NewProc("GetWindowTextW")
	pSetWindowText         = user32.NewProc("SetWindowTextW")
	pLoadCursor            = user32.NewProc("LoadCursorW")
	pSetThreadDpiContext   = user32.NewProc("SetThreadDpiAwarenessContext")
	pMessageBox            = user32.NewProc("MessageBoxW")
	pGetSysColorBrush      = user32.NewProc("GetSysColorBrush")
	pCreateFontIndirect    = dlgGdi32.NewProc("CreateFontIndirectW")
	pCreateSolidBrush      = dlgGdi32.NewProc("CreateSolidBrush")
	pDlgDeleteObject       = dlgGdi32.NewProc("DeleteObject")
	pSetTextColor          = dlgGdi32.NewProc("SetTextColor")
	pSetBkColor            = dlgGdi32.NewProc("SetBkColor")
	pSetBkMode             = dlgGdi32.NewProc("SetBkMode")
	pDwmSetWindowAttribute = dlgDwmapi.NewProc("DwmSetWindowAttribute")
)

const (
	cfUnicodeText = 13

	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	mbIconError       = 0x00000010
	mbIconQuestion    = 0x00000020
	mbIconInformation = 0x00000040
	mbDefButton2      = 0x00000100
	mbSetForeground   = 0x00010000
	mbTopmost         = 0x00040000
	idYes             = 6
)

func readClipboardText() (string, error) {
	avail, _, _ := pIsClipboardFormat.Call(cfUnicodeText)
	if avail == 0 {
		return "", fmt.Errorf("clipboard does not contain text")
	}
	ok, _, err := pOpenClipboard.Call(0)
	if ok == 0 {
		return "", fmt.Errorf("open clipboard: %v", err)
	}
	defer pCloseClipboard.Call()

	h, _, err := pGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return "", fmt.Errorf("read clipboard: %v", err)
	}
	sizeBytes, _, _ := pGlobalSize.Call(h)
	const maxClipBytes = 64 * 1024
	if sizeBytes > maxClipBytes {
		sizeBytes = maxClipBytes
	}
	if sizeBytes < 2 {
		return "", nil
	}
	ptr, _, err := pGlobalLock.Call(h)
	if ptr == 0 {
		return "", fmt.Errorf("lock clipboard: %v", err)
	}
	defer pGlobalUnlock.Call(h)

	buf := make([]uint16, sizeBytes/2)
	pRtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, uintptr(len(buf)*2))
	return windows.UTF16ToString(buf), nil
}

func showTrayNotice(title, msg string, isErr bool) {
	flags := uintptr(mbOK | mbSetForeground | mbTopmost)
	if isErr {
		flags |= mbIconError
	} else {
		flags |= mbIconInformation
	}
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(msg)
	pMessageBox.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), flags)
}

func confirmPinCert(pr xray.Profile, cert xray.CertInfo, role string) bool {
	body := fmt.Sprintf(
		"Server: %s:%d (SNI %s)\nCertificate: %s\n\nSubject: %s\nIssuer: %s\nExpires: %s\nSHA-256: %s\n\nPinning this certificate means Xray will only trust a server presenting this exact fingerprint.\nCompare the SHA-256 with your server operator before accepting.\n\nPin this certificate?",
		pr.Server, pr.Port, pr.SNI, role, cert.Subject, cert.Issuer, cert.NotAfter.Format("2006-01-02"), cert.SHA256,
	)
	t, _ := windows.UTF16PtrFromString("net-merge — Pin Certificate")
	m, _ := windows.UTF16PtrFromString(body)
	r, _, _ := pMessageBox.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)),
		uintptr(mbYesNo|mbIconQuestion|mbDefButton2|mbSetForeground|mbTopmost))
	return r == idYes
}

var (
	addPromptMu   sync.Mutex
	addPromptOpen bool
	addClassOnce  sync.Once
	addClassErr   error
)

const addDialogClass = "NetMergeAddProfileDlg"

type addDialogState struct {
	hwndLink  uintptr
	hwndName  uintptr
	font      uintptr
	dark      bool
	bgBrush   uintptr
	editBrush uintptr
	link      string
	name      string
	accepted  bool
}

var (
	activeDlgMu sync.Mutex
	activeDlgs  = map[uintptr]*addDialogState{}
)

func promptAddLink(initialLink string) (link, name string, ok bool, err error) {
	addPromptMu.Lock()
	if addPromptOpen {
		addPromptMu.Unlock()
		return "", "", false, nil
	}
	addPromptOpen = true
	addPromptMu.Unlock()
	defer func() {
		addPromptMu.Lock()
		addPromptOpen = false
		addPromptMu.Unlock()
	}()

	type result struct {
		link, name string
		ok         bool
		err        error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		l, n, accepted, e := runAddDialog(initialLink)
		ch <- result{l, n, accepted, e}
	}()
	r := <-ch
	return r.link, r.name, r.ok, r.err
}

func isAppsDarkTheme() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("AppsUseLightTheme")
	return err == nil && v == 0
}

func runAddDialog(initialLink string) (link, name string, ok bool, err error) {
	const (
		dpiPMv2         = ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
		wsOverlapped    = 0x00000000
		wsCaption       = 0x00C00000
		wsSysMenu       = 0x00080000
		wsChild         = 0x40000000
		wsVisible       = 0x10000000
		wsTabStop       = 0x00010000
		wsBorder        = 0x00800000
		esAutoHScroll   = 0x0080
		bsPushButton    = 0x00000000
		bsDefPushButton = 0x00000001
		wsExDlgModal    = 0x00000001
		wsExClientEdge  = 0x00000200
		wsExTopmost     = 0x00000008
		smCXScreen      = 0
		smCYScreen      = 1
		swShow          = 5
		wmSetFont       = 0x0030
		idcArrow        = 32512
		dwmDarkMode     = 20
	)
	pSetThreadDpiContext.Call(dpiPMv2)

	inst, _, _ := pGetModuleHandle.Call(0)
	clsPtr, _ := windows.UTF16PtrFromString(addDialogClass)

	addClassOnce.Do(func() {
		type wndClassEx struct {
			size, style                 uint32
			proc                        uintptr
			clsExtra, wndExtra          int32
			inst, icon, cursor, bg      uintptr
			menuName, className, iconSm uintptr
		}
		cur, _, _ := pLoadCursor.Call(0, idcArrow)
		bg, _, _ := pGetSysColorBrush.Call(15) // COLOR_3DFACE
		wc := wndClassEx{
			proc:      syscall.NewCallback(addDialogProc),
			inst:      inst,
			cursor:    cur,
			bg:        bg,
			className: uintptr(unsafe.Pointer(clsPtr)),
		}
		wc.size = uint32(unsafe.Sizeof(wc))
		atom, _, e := pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))
		if atom == 0 {
			addClassErr = e
		}
	})
	if addClassErr != nil {
		return "", "", false, addClassErr
	}

	titlePtr, _ := windows.UTF16PtrFromString("net-merge — Add VLESS Config")
	style := uintptr(wsOverlapped | wsCaption | wsSysMenu)
	exStyle := uintptr(wsExDlgModal | wsExTopmost)
	hwnd, _, e := pCreateWindowEx.Call(exStyle, uintptr(unsafe.Pointer(clsPtr)), uintptr(unsafe.Pointer(titlePtr)),
		style, 0, 0, 520, 220, 0, 0, inst, 0)
	if hwnd == 0 {
		return "", "", false, e
	}

	dpi := 96
	if d, _, _ := pGetDpiForWindow.Call(hwnd); d > 0 {
		dpi = int(d)
	}
	sc := func(v int) uintptr { return uintptr((v*dpi + 48) / 96) }

	winW := int(sc(520))
	winH := int(sc(220))
	sw, _, _ := pGetSystemMetrics.Call(smCXScreen)
	sh, _, _ := pGetSystemMetrics.Call(smCYScreen)
	x := (int(sw) - winW) / 2
	y := (int(sh) - winH) / 2
	user32.NewProc("SetWindowPos").Call(hwnd, 0, uintptr(x), uintptr(y), uintptr(winW), uintptr(winH), 0x0004) // SWP_NOZORDER

	dark := isAppsDarkTheme()
	if dark {
		v := int32(1)
		pDwmSetWindowAttribute.Call(hwnd, dwmDarkMode, uintptr(unsafe.Pointer(&v)), 4)
	}

	st := &addDialogState{dark: dark}
	if dark {
		st.bgBrush, _, _ = pCreateSolidBrush.Call(0x00202020)
		st.editBrush, _, _ = pCreateSolidBrush.Call(0x002B2B2B)
	}
	st.font = createUIFont(dpi)

	activeDlgMu.Lock()
	activeDlgs[hwnd] = st
	activeDlgMu.Unlock()
	defer func() {
		activeDlgMu.Lock()
		delete(activeDlgs, hwnd)
		activeDlgMu.Unlock()
		if st.font != 0 {
			pDlgDeleteObject.Call(st.font)
		}
		if st.bgBrush != 0 {
			pDlgDeleteObject.Call(st.bgBrush)
		}
		if st.editBrush != 0 {
			pDlgDeleteObject.Call(st.editBrush)
		}
	}()

	mkCtrl := func(ex uintptr, cls, text string, s uintptr, cx, cy, cw, ch int, id uintptr) uintptr {
		cPtr, _ := windows.UTF16PtrFromString(cls)
		tPtr, _ := windows.UTF16PtrFromString(text)
		h, _, _ := pCreateWindowEx.Call(ex, uintptr(unsafe.Pointer(cPtr)), uintptr(unsafe.Pointer(tPtr)),
			wsChild|wsVisible|s, sc(cx), sc(cy), sc(cw), sc(ch), hwnd, id, inst, 0)
		if h != 0 && st.font != 0 {
			pSendMessage.Call(h, wmSetFont, st.font, 1)
		}
		return h
	}

	const (
		idLink   = 101
		idPaste  = 102
		idName   = 103
		idOK     = 1 // IDOK
		idCancel = 2 // IDCANCEL
	)

	mkCtrl(0, "STATIC", "VLESS share link (vless://...):", 0, 16, 14, 470, 20, 0)
	st.hwndLink = mkCtrl(wsExClientEdge, "EDIT", initialLink, wsTabStop|wsBorder|esAutoHScroll, 16, 36, 396, 26, idLink)
	mkCtrl(0, "BUTTON", "Paste", wsTabStop|bsPushButton, 420, 35, 70, 28, idPaste)
	mkCtrl(0, "STATIC", "Display name (optional — defaults to link label):", 0, 16, 74, 470, 20, 0)
	st.hwndName = mkCtrl(wsExClientEdge, "EDIT", "", wsTabStop|wsBorder|esAutoHScroll, 16, 96, 474, 26, idName)
	mkCtrl(0, "BUTTON", "Add Config", wsTabStop|bsDefPushButton, 290, 138, 100, 30, idOK)
	mkCtrl(0, "BUTTON", "Cancel", wsTabStop|bsPushButton, 398, 138, 92, 30, idCancel)

	pShowWindow.Call(hwnd, swShow)
	pUpdateWindow.Call(hwnd)
	pSetForegroundWindow.Call(hwnd)
	pSetFocus.Call(st.hwndLink)

	type winMSG struct {
		hwnd           uintptr
		message        uint32
		wParam, lParam uintptr
		time           uint32
		pt             struct{ x, y int32 }
		_              uint32
	}
	var m winMSG
	for {
		ret, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		handled, _, _ := pIsDialogMessage.Call(hwnd, uintptr(unsafe.Pointer(&m)))
		if handled == 0 {
			pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			pDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
		}
	}
	return st.link, st.name, st.accepted, nil
}

func createUIFont(dpi int) uintptr {
	type logFont struct {
		height, width, esc, orient, weight int32
		italic, under, strike, charSet     byte
		outPrec, clipPrec, quality, pitch  byte
		face                               [32]uint16
	}
	lf := logFont{
		height:  -int32((14*dpi + 48) / 96),
		weight:  400,
		charSet: 1, // DEFAULT_CHARSET
		quality: 5, // CLEARTYPE_QUALITY
	}
	copy(lf.face[:], windows.StringToUTF16("Segoe UI"))
	h, _, _ := pCreateFontIndirect.Call(uintptr(unsafe.Pointer(&lf)))
	return h
}

func readWindowText(hwnd uintptr) string {
	n, _, _ := pGetWindowTextLength.Call(hwnd)
	if n == 0 {
		return ""
	}
	buf := make([]uint16, n+1)
	pGetWindowText.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), n+1)
	return windows.UTF16ToString(buf)
}

func addDialogProc(hwnd, message, wParam, lParam uintptr) uintptr {
	const (
		wmDestroy        = 0x0002
		wmClose          = 0x0010
		wmEraseBkgnd     = 0x0014
		wmCommand        = 0x0111
		wmCtlColorEdit   = 0x0133
		wmCtlColorStatic = 0x0138
		idPaste          = 102
		idOK             = 1
		idCancel         = 2
	)
	activeDlgMu.Lock()
	st := activeDlgs[hwnd]
	activeDlgMu.Unlock()

	switch message {
	case wmEraseBkgnd:
		if st != nil && st.dark && st.bgBrush != 0 {
			type rect struct{ left, top, right, bottom int32 }
			var rc rect
			user32.NewProc("GetClientRect").Call(hwnd, uintptr(unsafe.Pointer(&rc)))
			user32.NewProc("FillRect").Call(wParam, uintptr(unsafe.Pointer(&rc)), st.bgBrush)
			return 1
		}
	case wmCtlColorStatic:
		if st != nil && st.dark && st.bgBrush != 0 {
			pSetTextColor.Call(wParam, 0x00F0F0F0)
			pSetBkMode.Call(wParam, 1) // TRANSPARENT
			return st.bgBrush
		}
	case wmCtlColorEdit:
		if st != nil && st.dark && st.editBrush != 0 {
			pSetTextColor.Call(wParam, 0x00F5F5F5)
			pSetBkColor.Call(wParam, 0x002B2B2B)
			return st.editBrush
		}
	case wmCommand:
		id := uint16(wParam & 0xFFFF)
		switch id {
		case idPaste:
			if st != nil {
				if txt, err := readClipboardText(); err == nil {
					p, _ := windows.UTF16PtrFromString(strings.TrimSpace(txt))
					pSetWindowText.Call(st.hwndLink, uintptr(unsafe.Pointer(p)))
				}
			}
			return 0
		case idOK:
			if st != nil {
				st.link = strings.TrimSpace(readWindowText(st.hwndLink))
				st.name = strings.TrimSpace(readWindowText(st.hwndName))
				st.accepted = true
			}
			pDestroyWindow.Call(hwnd)
			return 0
		case idCancel:
			pDestroyWindow.Call(hwnd)
			return 0
		}
	case wmClose:
		pDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		pPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := pDefWindowProc.Call(hwnd, message, wParam, lParam)
	return r
}
