// Package tray is the notification-area icon: green/grey for on/off, live speeds on hover, and
// a menu to pause, change the IPv6 mode, start at sign-in or quit.
package tray

import (
	"context"
	"fmt"
	"math"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"fyne.io/systray"

	"net-merge/internal/engine"
	"net-merge/internal/icon"
	"net-merge/internal/logx"
	"net-merge/internal/nics"
	"net-merge/internal/platform"
	"net-merge/internal/provider"
	"net-merge/internal/state"
	"net-merge/internal/tun"
	"net-merge/internal/xray"
)

const trayRows = 4 // adapters shown in the menu; extra rows stay hidden

// TunnelControl lets the tray trigger an immediate tunnel sync and read live tunnel diagnostics.
type TunnelControl interface {
	SyncNow()
	Statuses() []xray.Status
	Failures() map[string]error
	BinaryStatus() (path string, downloading bool, err error)
}

// Run shows the tray icon and blocks until Quit, and closes ready once the icon exists. With
// startOn it merges as soon as it can (at once, or, with autoPause, once two connections work).
func Run(t *tun.Tun, sched *engine.Scheduler, bal *engine.Balancer, stateDir, version string, startOn, autoPause bool, ready chan struct{}) {
	RunWithTunnels(t, sched, bal, nil, stateDir, version, startOn, autoPause, ready)
}

// RunWithTunnels is Run with live tunnel control so tray profile edits take effect immediately.
func RunWithTunnels(t *tun.Tun, sched *engine.Scheduler, bal *engine.Balancer, tunnels TunnelControl, stateDir, version string, startOn, autoPause bool, ready chan struct{}) {
	ui := &trayUI{tun: t, sched: sched, bal: bal, tunnels: tunnels, stateDir: stateDir, version: version, startOn: startOn,
		iconOn: icon.Tray(true), iconOff: icon.Tray(false), ready: ready}
	ui.ap.enabled = autoPause
	ui.providers = provider.New()
	defer ui.providers.Close()
	exit := func() { removeTraySpeed(); t.Close(); state.Clear(stateDir) }
	systray.Run(ui.onReady, exit)
	exit() // macOS's Run returns on Quit without calling onExit; both are idempotent
}

type tunClickKind int

const (
	tunClickMode tunClickKind = iota
	tunClickDefault
	tunClickAdapterProf
	tunClickAdapterInst
	tunClickAddClipboard
	tunClickAddManual
	tunClickProfDefault
	tunClickProfPin
	tunClickProfRemove
)

type tunClick struct {
	kind   tunClickKind
	mode   string
	row    int
	slot   int
	inst   int
	useCA  bool
	pinRow int
}

type trayUI struct {
	tun      *tun.Tun
	bal      *engine.Balancer
	sched    *engine.Scheduler
	tunnels  TunnelControl
	stateDir string
	version  string
	startOn  bool
	iconOn   []byte
	iconOff  []byte
	ready    chan struct{} // closed once the tray icon exists

	ap autoPauser

	limitClicks chan limitClick
	rowNames    [trayRows]string
	limitUnlim  [trayRows]*menuItem
	limitPreset [trayRows][]*menuItem

	// Per-adapter tunnel controls (in each adapter row's submenu).
	adapterTunStatus  [trayRows]*menuItem
	adapterDefault    [trayRows]*menuItem
	adapterProfSlots  [trayRows][maxTrayProfiles]*menuItem
	adapterInstParent [trayRows]*menuItem
	adapterInstItems  [trayRows][]*menuItem

	// Top-level tunnel controls.
	tunnelModeMenu   *menuItem
	modeDirect       *menuItem
	modeTunnel       *menuItem
	modeMixed        *menuItem
	defaultProfMenu  *menuItem
	defaultNone      *menuItem
	defaultSlots     [maxTrayProfiles]*menuItem
	profilesMenu     *menuItem
	addClipboardItem *menuItem
	addManualItem    *menuItem
	profilesEmpty    *menuItem
	profSub          [maxTrayProfiles]*menuItem
	profInfo         [maxTrayProfiles]*menuItem
	profUseDefault   [maxTrayProfiles]*menuItem
	profPinMenu      [maxTrayProfiles]*menuItem
	profPinDefault   [maxTrayProfiles]*menuItem
	profPinCA        [maxTrayProfiles]*menuItem
	profPinAdapter   [maxTrayProfiles][trayRows]*menuItem
	profRemove       [maxTrayProfiles]*menuItem

	tunClicks  chan tunClick
	tunRefresh chan struct{}
	profIDs    [maxTrayProfiles]string
	dialogBusy atomic.Bool
	pinBusy    atomic.Bool

	lastModeTitle        string
	lastDefaultTitle     string
	lastAdapterTun       [trayRows]string
	lastAdapterInst      [trayRows]string
	lastAdapterSlotTitle [trayRows][maxTrayProfiles]string
	lastAdapterSlotShown [trayRows][maxTrayProfiles]bool
	lastProfTitles       [maxTrayProfiles]string
	lastProfInfos        [maxTrayProfiles]string
	lastProfShown        [maxTrayProfiles]bool
	lastProfTLS          [maxTrayProfiles]*bool
	lastProfPinShown     [maxTrayProfiles][trayRows]bool
	lastEmptyShown       *bool
	lastPinAdapters      [trayRows]string
	lastProfilesErr      string
	lastBinaryWarn       string

	header, toggleItem, v6Item, autoItem, signInItem *menuItem
	coolItem, gameItem                               *menuItem
	versionItem                                      *menuItem
	updatesItem                                      *menuItem
	speedItem                                        *menuItem // macOS and Windows, else nil
	showSpeed                                        bool
	lastSpeed                                        string
	checkUpdates, updateShown                        atomic.Bool
	recheck                                          chan struct{}
	newRelease                                       chan string // from watchUpdates to the menu loop
	rows                                             []*menuItem
	lastOn                                           *bool
	lastHeader                                       string
	lastTip                                          string
	lastRows                                         [trayRows]string
	lastErr                                          string
	busyUntil                                        time.Time
	ispItem                                          *menuItem
	prefs                                            state.TrayPreferences
	providers                                        *provider.Resolver
	adaptersKey                                      string
	adapters                                         []nics.Nic
	kinds                                            map[string]nics.Kind
	lastKinds                                        [trayRows]nics.Kind
}

func (u *trayUI) setupMenu() *menuItem {
	var err error
	u.prefs, err = state.LoadTrayPreferences(u.stateDir)
	if err != nil {
		logx.Printf("warning: tray preferences: %v\n", err)
	}
	if u.ready != nil {
		close(u.ready)
	}
	systray.SetIcon(u.iconOff)
	systray.SetTooltip("net-merge")
	settings, _ := state.LoadSettings(u.stateDir) // a bad file was already reported at start
	startMenu(settings.PlainMenu)
	u.header = addMenuItem("net-merge", "")
	u.header.Disable()
	addSeparator()
	u.limitClicks = make(chan limitClick, trayRows)
	u.tunClicks = make(chan tunClick, 16)
	u.tunRefresh = make(chan struct{}, 1)
	watchTun := func(it *menuItem, act tunClick) {
		go func() {
			for range it.ClickedCh {
				u.tunClicks <- act
			}
		}()
	}
	for i := 0; i < trayRows; i++ {
		r := addMenuItem("", "Click to cap this adapter's speed or pick its tunnel profile")
		setAdapterIcon(r, nics.Unknown)
		u.rows = append(u.rows, r)
		addLimit := func(mbitPerSec float64, title string) *menuItem {
			it := r.AddSubMenuItemCheckbox(title, limitTip(mbitPerSec), false)
			go func() {
				for range it.ClickedCh {
					u.limitClicks <- limitClick{row: i, mbitPerSec: mbitPerSec}
				}
			}()
			return it
		}
		u.limitUnlim[i] = addLimit(0, "Unlimited")
		for _, mbitPerSec := range limitPresets {
			u.limitPreset[i] = append(u.limitPreset[i], addLimit(mbitPerSec, limitText(mbitPerSec)))
		}
		r.AddSeparator()
		u.adapterTunStatus[i] = r.AddSubMenuItem("Tunnel: Direct", "")
		u.adapterTunStatus[i].Disable()
		u.adapterDefault[i] = r.AddSubMenuItemCheckbox("Follow Default", "Use All Adapters Profile (or go Direct in Mixed mode)", true)
		watchTun(u.adapterDefault[i], tunClick{kind: tunClickAdapterProf, row: i, slot: -1})
		for j := 0; j < maxTrayProfiles; j++ {
			it := r.AddSubMenuItemCheckbox(fmt.Sprintf("Profile %d", j+1), "Send this adapter's flows through this VLESS profile", false)
			watchTun(it, tunClick{kind: tunClickAdapterProf, row: i, slot: j})
			u.adapterProfSlots[i][j] = it
		}
		u.adapterInstParent[i] = r.AddSubMenuItem("Instances: 1x", "Number of Xray instances for this adapter")
		for _, n := range instancePresets {
			it := u.adapterInstParent[i].AddSubMenuItemCheckbox(fmt.Sprintf("%dx", n), "Spread this adapter's flows across this many Xray instances", n == 1)
			watchTun(it, tunClick{kind: tunClickAdapterInst, row: i, inst: n})
			u.adapterInstItems[i] = append(u.adapterInstItems[i], it)
		}
		// Add the children while the row is still in the menu: on Windows a hidden item is
		// removed from the menu, so converting it to a submenu afterwards fails and only the
		// entries added later (when they are first checked) would appear.
		for j := 0; j < maxTrayProfiles; j++ {
			u.adapterProfSlots[i][j].Hide()
		}
		r.Hide()
	}
	addSeparator()
	u.tunnelModeMenu = addMenuItem("Tunnel Mode: Direct", "Choose how adapters route traffic through Xray (VLESS)")
	u.modeDirect = u.tunnelModeMenu.AddSubMenuItemCheckbox("Direct (No Tunnel)", "Send every adapter directly as usual", true)
	u.modeTunnel = u.tunnelModeMenu.AddSubMenuItemCheckbox("Tunnel (All Adapters)", "Route every adapter through Xray; fails closed if an adapter cannot tunnel", false)
	u.modeMixed = u.tunnelModeMenu.AddSubMenuItemCheckbox("Mixed (Assigned Only)", "Route only adapters with a profile through Xray; others go direct", false)
	watchTun(u.modeDirect, tunClick{kind: tunClickMode, mode: state.ModeDirect})
	watchTun(u.modeTunnel, tunClick{kind: tunClickMode, mode: state.ModeTunnel})
	watchTun(u.modeMixed, tunClick{kind: tunClickMode, mode: state.ModeMixed})

	u.defaultProfMenu = addMenuItem("All Adapters Profile: None", "Default VLESS profile applied to adapters without a per-adapter override")
	u.defaultNone = u.defaultProfMenu.AddSubMenuItemCheckbox("None", "Do not set a default profile", true)
	watchTun(u.defaultNone, tunClick{kind: tunClickDefault, slot: -1})
	for j := 0; j < maxTrayProfiles; j++ {
		it := u.defaultProfMenu.AddSubMenuItemCheckbox(fmt.Sprintf("Profile %d", j+1), "Use this profile for all adapters by default", false)
		watchTun(it, tunClick{kind: tunClickDefault, slot: j})
		u.defaultSlots[j] = it
		it.Hide()
	}

	u.profilesMenu = addMenuItem("Tunnel Profiles", "Add VLESS links, pin server certificates, or remove profiles")
	u.addClipboardItem = u.profilesMenu.AddSubMenuItem("Add Config from Clipboard", "Import a vless:// share link currently copied to your clipboard")
	u.addManualItem = u.profilesMenu.AddSubMenuItem("Add Config (Type / Name)...", "Paste or type a vless:// share link and an optional name")
	watchTun(u.addClipboardItem, tunClick{kind: tunClickAddClipboard})
	watchTun(u.addManualItem, tunClick{kind: tunClickAddManual})
	u.profilesMenu.AddSeparator()
	u.profilesEmpty = u.profilesMenu.AddSubMenuItem("No saved profiles yet", "")
	u.profilesEmpty.Disable()
	for j := 0; j < maxTrayProfiles; j++ {
		sub := u.profilesMenu.AddSubMenuItem(fmt.Sprintf("Profile %d", j+1), "")
		info := sub.AddSubMenuItem("-", "")
		info.Disable()
		useDef := sub.AddSubMenuItem("Use for All Adapters", "Set as All Adapters Profile")
		pinMenu := sub.AddSubMenuItem("Pin Certificate", "Fetch and pin the server TLS certificate")
		pinDef := pinMenu.AddSubMenuItem("Via Default Route", "Fetch certificate using the default internet route")
		pinCA := pinMenu.AddSubMenuItem("Via Default Route (Issuer CA)", "Pin the issuing CA certificate instead of the leaf server cert")
		watchTun(useDef, tunClick{kind: tunClickProfDefault, slot: j})
		watchTun(pinDef, tunClick{kind: tunClickProfPin, slot: j, pinRow: -1, useCA: false})
		watchTun(pinCA, tunClick{kind: tunClickProfPin, slot: j, pinRow: -1, useCA: true})
		for row := 0; row < trayRows; row++ {
			pa := pinMenu.AddSubMenuItem(fmt.Sprintf("Via Adapter %d", row+1), "Fetch certificate through this specific adapter")
			watchTun(pa, tunClick{kind: tunClickProfPin, slot: j, pinRow: row, useCA: false})
			u.profPinAdapter[j][row] = pa
			pa.Hide()
		}
		rem := sub.AddSubMenuItem("Remove Profile", "Delete this profile and its adapter assignments")
		watchTun(rem, tunClick{kind: tunClickProfRemove, slot: j})
		u.profSub[j] = sub
		u.profInfo[j] = info
		u.profUseDefault[j] = useDef
		u.profPinMenu[j] = pinMenu
		u.profPinDefault[j] = pinDef
		u.profPinCA[j] = pinCA
		u.profRemove[j] = rem
		sub.Hide()
	}
	addSeparator()
	u.ispItem = addMenuItemCheckbox("Show ISP Names", "Asks ipwho.is (ipinfo.io as fallback) through each adapter; each service receives that adapter's public IP. On until you untick it.", u.prefs.LookupISP)
	u.v6Item = addMenuItemCheckbox("Use All Adapters", "Ticked: apps are pushed to IPv4 so every adapter is used. Unticked: IPv6 is allowed and funnels onto the adapters that have it.", u.bal.V6Mode() == engine.V6Auto)
	u.gameItem = addMenuItemCheckbox("Game Mode", "Detects active game or voice UDP streams and keeps new downloads off that connection.", u.sched.GameMode())
	u.autoItem = addMenuItemCheckbox("Auto-Pause", "Pauses merging by itself when fewer than two connections have internet, and starts it again when a second one works. Pausing or starting by hand always wins.", u.ap.enabled)
	u.coolItem = addMenuItemCheckbox("Cool Down Phone", coolTip(u.sched.CoolRate()), u.sched.PhoneCooling())
	u.signInItem = addMenuItemCheckbox("Start at Sign-In", "Starts net-merge when you sign in, with no password or admin prompt.", platform.AutostartEnabled())
	u.checkUpdates.Store(!settings.NoUpdateCheck)
	u.recheck = make(chan struct{}, 1)
	u.newRelease = make(chan string)
	u.updatesItem = addMenuItemCheckbox("Check For Updates", "Asks GitHub for the newest release number at start and every 6 hours.", !settings.NoUpdateCheck)
	u.showSpeed = !settings.HideSpeed
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" { // Linux panels: net-merge status -waybar
		u.speedItem = addMenuItemCheckbox("Show Speed", "Shows download and upload beside the icon: all connections while merging, the default one while paused.", u.showSpeed)
		setSymbol(u.speedItem, "speed")
	}
	u.toggleItem = addMenuItem("Start Merging", "")
	u.versionItem = addMenuItem(versionLabel(u.version), versionTip)
	quit := addMenuItem("Quit", "Turns system-wide mode off and exits")
	for it, name := range map[*menuItem]string{
		u.header: "speed", u.tunnelModeMenu: "vpn", u.defaultProfMenu: "shield", u.profilesMenu: "profiles",
		u.ispItem: "isp", u.v6Item: "globe", u.gameItem: "game",
		u.autoItem: "link", u.coolItem: "cool", u.signInItem: "person", u.updatesItem: "sync", u.toggleItem: "play",
		u.versionItem: "info", quit: "power",
	} {
		setSymbol(it, name)
	}
	return quit
}

func (u *trayUI) onReady() {
	quit := u.setupMenu()
	go u.watchUpdates()

	go func() {
		u.ap.start(u.startOn)
		switch {
		case !u.startOn:
		case u.ap.enabled:
			// Merging starts when two connections work. The adapter is made now, before a phone is
			// plugged in, because on macOS making it later would drop that phone's link.
			if err := u.tun.Warm(); err != nil {
				logx.Printf("warning: %v\n", err)
			}
		default:
			u.turn(true)
		}
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			u.refresh()
			select {
			case <-u.ispItem.ClickedCh:
				u.toggleISP()
			case <-u.toggleItem.ClickedCh:
				u.manual(!u.tun.IsOn())
			case <-u.gameItem.ClickedCh:
				on := !u.gameItem.Checked()
				u.lastErr = ""
				if err := u.saveSetting(func(s *state.Settings) { s.GameMode = on }); err != nil {
					u.lastErr = "keep a connection free: " + err.Error()
					logx.Printf("error: %s\n", u.lastErr)
				} else if on {
					u.gameItem.Check()
				} else {
					u.gameItem.Uncheck()
				}
				u.sched.SetGameMode(u.gameItem.Checked())
			case <-u.autoItem.ClickedCh:
				if u.autoItem.Checked() {
					u.autoItem.Uncheck()
				} else {
					u.autoItem.Check()
				}
				u.ap.setEnabled(u.autoItem.Checked(), u.tun.IsOn())
			case <-u.signInItem.ClickedCh:
				on := !u.signInItem.Checked()
				u.lastErr = ""
				if err := platform.SetAutostart(on); err != nil {
					u.lastErr = "start at sign-in: " + err.Error()
					logx.Printf("error: %s\n", u.lastErr)
				} else if on {
					u.signInItem.Check()
				} else {
					u.signInItem.Uncheck()
				}
			case <-u.v6Item.ClickedCh:
				if u.v6Item.Checked() {
					u.v6Item.Uncheck()
					u.bal.SetV6Mode(engine.V6On)
				} else {
					u.v6Item.Check()
					u.bal.SetV6Mode(engine.V6Auto)
				}
			case <-u.coolItem.ClickedCh:
				on := !u.coolItem.Checked()
				u.lastErr = ""
				// Saved first, so the box never shows a choice that is gone after a restart.
				if err := u.saveSetting(func(s *state.Settings) { s.PhoneCooling = on }); err != nil {
					u.lastErr = "cool down phone hotspots: " + err.Error()
					logx.Printf("error: %s\n", u.lastErr)
				} else if on {
					u.coolItem.Check()
				} else {
					u.coolItem.Uncheck()
				}
				u.sched.SetPhoneCooling(u.coolItem.Checked())
			case <-u.speedClicks():
				on := !u.speedItem.Checked()
				u.lastErr = ""
				if err := u.saveSetting(func(s *state.Settings) { s.HideSpeed = !on }); err != nil {
					u.lastErr = "show speed: " + err.Error()
					logx.Printf("error: %s\n", u.lastErr)
					continue
				}
				if on {
					u.speedItem.Check()
				} else {
					u.speedItem.Uncheck()
				}
				u.showSpeed = on
			case latest := <-u.newRelease:
				if u.checkUpdates.Load() { // not unticked meanwhile
					u.showUpdate(latest)
				}
			case <-u.updatesItem.ClickedCh:
				on := !u.updatesItem.Checked()
				u.lastErr = ""
				if err := u.saveSetting(func(s *state.Settings) { s.NoUpdateCheck = !on }); err != nil {
					u.lastErr = "check for updates: " + err.Error()
					logx.Printf("error: %s\n", u.lastErr)
					continue
				}
				if on {
					u.updatesItem.Check()
				} else {
					u.updatesItem.Uncheck()
				}
				u.setUpdateCheck(on)
			case <-u.versionItem.ClickedCh:
				if err := platform.OpenURL(u.versionURL()); err != nil {
					logx.Printf("error: opening the release page: %v\n", err)
				}
			case c := <-u.limitClicks:
				if c.name != "" {
					u.applyLimit(c.name, c.mbitPerSec)
				} else {
					u.applyLimit(u.rowNames[c.row], c.mbitPerSec)
				}
			case act := <-u.tunClicks:
				u.handleTunClick(act)
			case <-u.tunRefresh:
				// handled by the next loop iteration's u.refresh()
			case <-quit.ClickedCh:
				systray.Quit()
				return
			case <-tick.C:
				if req, ok := state.TakeAlias(u.stateDir); ok {
					if err := state.SetAlias(u.stateDir, req.Adapter, req.Alias); err != nil {
						u.lastErr = "alias: " + err.Error()
					} else if p, err := state.LoadTrayPreferences(u.stateDir); err == nil {
						u.applyPrefs(p)
					}
				}
				if req, ok := state.TakeLimit(u.stateDir); ok { // `net-merge limit ...` from a terminal
					u.applyLimit(req.Adapter, req.Mbps)
				}
				switch { // `net-merge on|off|quit` from a terminal
				case state.TakeMarker(u.stateDir, "quit"):
					systray.Quit()
					return
				case state.TakeMarker(u.stateDir, "off"):
					u.manual(false)
				case state.TakeMarker(u.stateDir, "on"):
					u.manual(true)
				}
				switch u.ap.tick(time.Now(), u.tun.IsOn(), u.usable(), u.movingFlows()) {
				case autoPause:
					u.turn(false)
				case autoResume:
					if u.turn(true); !u.tun.IsOn() {
						u.ap.resumeFailed()
					}
				}
			}
		}
	}()
}

// manual is a switch by the user (menu or `net-merge on|off`), which pausing by itself must respect.
func (u *trayUI) manual(on bool) {
	u.ap.userSet(on, u.usable())
	u.turn(on)
}

// usable is how many connections reach the internet right now.
func (u *trayUI) usable() (n int) {
	for _, s := range u.sched.Snapshot() {
		if s.Present && (s.State == "up" || s.State6 == "up") {
			n++
		}
	}
	return n
}

// movingFlows is how many connections net-merge is relaying while data is really moving. Idle
// keep-alive connections are always open, so they don't count and don't hold back a pause.
func (u *trayUI) movingFlows() (n int64) {
	var rate float64
	for _, s := range u.sched.Snapshot() {
		if s.Present {
			n += s.Active
			rate += s.RateIn + s.RateOut
		}
	}
	if rate < quietRate {
		return 0
	}
	return n
}

func (u *trayUI) turn(on bool) {
	u.lastErr = ""
	if !on {
		u.tun.Off()
		state.Clear(u.stateDir)
		return
	}
	u.setHeader("Turning On...")
	if err := u.tun.On(); err != nil {
		u.lastErr = err.Error()
		logx.Printf("error: %v\n", err)
	}
}

func (u *trayUI) setHeader(s string) {
	if s != u.lastHeader {
		u.header.SetTitle(s)
		u.lastHeader = s
	}
}

func (u *trayUI) refresh() {
	on := u.tun.IsOn()
	var live []engine.SlotStats
	for _, s := range u.sched.Snapshot() {
		if s.Present {
			live = append(live, s)
		}
	}
	u.refreshMenu(on, live)
	u.refreshProfiles()
}

func (u *trayUI) refreshMenu(on bool, live []engine.SlotStats) {
	u.refreshMetadata(live)
	if u.lastOn == nil || *u.lastOn != on {
		if on {
			systray.SetIcon(u.iconOn)
			u.toggleItem.SetTitle("Pause Merging")
			setSymbol(u.toggleItem, "pause")
		} else {
			systray.SetIcon(u.iconOff)
			u.toggleItem.SetTitle("Start Merging")
			setSymbol(u.toggleItem, "play")
		}
		u.lastOn = &on
	}

	// Speeds are each adapter's real traffic from the OS's counters, i.e. every app (qBittorrent binds
	// to adapters directly and never passes through net-merge), and they are shown even when paused.
	var down, up float64
	for _, s := range live {
		down += s.LinkIn
		up += s.LinkOut
	}
	u.refreshSpeed(on, live)
	state := stateWord(on)
	if !on && u.ap.enabled && u.ap.waiting && !u.ap.manualOff {
		state = "Paused: One Connection"
	}

	if u.lastErr != "" {
		u.setHeader("Error: " + shorten(u.lastErr, 70))
	} else {
		u.setHeader(fmt.Sprintf("%s  ·  ↓%s ↑%s Mbps", state, mbps(down), mbps(up)))
	}

	for i, r := range u.rows {
		if i >= len(live) {
			if u.lastRows[i] != "" {
				r.Hide()
				u.lastRows[i] = ""
				u.rowNames[i] = ""
				u.lastKinds[i] = ""
			}
			continue
		}
		s := live[i]
		u.rowNames[i] = s.Name
		isp := u.providers.Get(s.Name)
		txt := menuText(adapterRow(s, on, u.prefs.Aliases[s.Name], isp))
		if txt != u.lastRows[i] {
			r.SetTitle(txt)
			r.Show()
			u.lastRows[i] = txt
		}
		kind := rowKind(u.kinds, s)
		if kind != u.lastKinds[i] {
			setAdapterIcon(r, kind)
			u.lastKinds[i] = kind
		}
		u.showLimit(i, s.LimitMbps)
	}

	// Hover tooltip: one line per adapter, so speeds are visible without opening the menu.
	tipLive := append([]engine.SlotStats(nil), live...)
	for i := range tipLive {
		if alias := u.prefs.Aliases[tipLive[i].Name]; alias != "" {
			tipLive[i].Name = alias
		}
	}
	tip := trayTooltip(state, down, up, tipLive)
	if tip != u.lastTip {
		systray.SetTooltip(tip)
		u.lastTip = tip
	}
}

// refreshMetadata only enumerates hardware when the adapter/address set changes.
// The resolver separately coalesces these UI refreshes into one lookup per address.
func (u *trayUI) refreshMetadata(live []engine.SlotStats) {
	var key strings.Builder
	for _, s := range live {
		fmt.Fprintf(&key, "%s/%s/%s\x00", s.Name, s.IP, s.IP6)
	}
	if key.String() != u.adaptersKey {
		u.adaptersKey = key.String()
		u.kinds = nics.AdapterKinds()
		u.adapters = nil
		for _, s := range live {
			ifc, err := net.InterfaceByName(s.Name)
			if err == nil {
				u.adapters = append(u.adapters, nics.Nic{Name: s.Name, Index: ifc.Index, IP: net.ParseIP(s.IP), IP6: net.ParseIP(s.IP6)})
			}
		}
	}
	u.providers.Refresh(u.adapters, u.prefs.LookupISP)
}

// rowKind is the icon of an adapter's row. The driver and description decide it, except for a link
// the scheduler treats as a phone: an iPhone hotspot joined over Wi-Fi (found by its address) or an
// adapter named with -phone, which its driver doesn't reveal.
func rowKind(kinds map[string]nics.Kind, s engine.SlotStats) nics.Kind {
	if s.Phone {
		return nics.Phone
	}
	if k := kinds[s.Name]; k != "" {
		return k
	}
	return nics.Unknown
}

func (u *trayUI) toggleISP() {
	want := !u.ispItem.Checked() // what the click asked for, whatever the file says by now
	p, err := state.UpdateTrayPreferences(u.stateDir, func(p *state.TrayPreferences) { p.LookupISP = want })
	if err != nil {
		u.lastErr = "ISP lookup preference: " + err.Error()
		logx.Printf("error: %s\n", u.lastErr)
		return
	}
	u.applyPrefs(p)
}

// applyPrefs puts preferences read from disk on screen: net-merge isp-names or alias may have
// changed them since the tray started.
func (u *trayUI) applyPrefs(p state.TrayPreferences) {
	u.prefs = p
	if p.LookupISP {
		u.ispItem.Check()
	} else {
		u.ispItem.Uncheck()
	}
	u.providers.Refresh(u.adapters, p.LookupISP) // turning off cancels pending requests now
}

func adapterRow(s engine.SlotStats, on bool, alias, isp string) string {
	name := s.Name
	if alias != "" {
		name = alias
	}
	if isp != "" && isp != name {
		name += " · " + shorten(isp, 45)
	}
	// Keep the numeric traffic suffix left-to-right after an Arabic/Hebrew alias.
	txt := fmt.Sprintf("%s\u200e  ↓%s ↑%s", name, mbps(s.LinkIn), mbps(s.LinkOut))
	if s.LimitMbps > 0 {
		txt += "  max " + strconv.FormatFloat(s.LimitMbps, 'f', -1, 64)
	}
	if on && s.CoolMbps > 0 { // only traffic net-merge relays is held back, so say it only while merging
		txt += "  cooling " + strconv.FormatFloat(s.CoolMbps, 'f', -1, 64)
	}
	if s.State != "up" && s.State6 != "up" { // neither family verified yet, or no internet
		txt += "  - " + s.State
	}
	return txt
}

// Windows 11 shows only the first 64 characters of a tray tooltip (measured: the text stopped mid-
// line at exactly 64), although the API accepts 128. So the hover text drops detail until it fits.
const tooltipMax = 63

// stateWord is how the tray names the two states.
func stateWord(on bool) string {
	if on {
		return "Merging"
	}
	return "Paused"
}

// versionLabel is the line above Quit, so a bug report has the version without a terminal.
// Release builds pass "0.3.3" and get "v0.3.3"; a build from source says "dev".
func versionLabel(v string) string {
	if v = strings.TrimSpace(v); v == "" {
		v = "dev"
	}
	return withV(v)
}

// updateLabel is the version line once GitHub has a newer release.
func updateLabel(running string) string { return versionLabel(running) + " (Update Available)" }

// withV adds the "v" that releases are tagged with, unless the build says "dev" or has one already.
func withV(v string) string {
	if v == "" || v == "dev" || strings.HasPrefix(v, "v") {
		return v
	}
	return "v" + v
}

// trayTooltip lists each adapter's speed and a Total line, e.g.
//
//	Merging
//	Eth 3 ↓16 ↑0.2
//	Eth 4 ↓79 ↑7.0
//	Total ↓95 ↑7.2 Mbps
//
// It drops detail (the app name, then per-adapter upload, then the unit) until it fits; every
// adapter keeps its download speed and the total is always shown.
func trayTooltip(state string, down, up float64, live []engine.SlotStats) string {
	build := func(head string, withUp bool, unit string) string {
		lines := []string{head}
		for _, s := range live {
			l := shortName(s.Name) + " ↓" + mbps(s.LinkIn)
			if withUp {
				l += " ↑" + mbps(s.LinkOut)
			}
			if s.State == "no internet" && s.State6 != "up" {
				l += " (no net)"
			}
			lines = append(lines, l)
		}
		lines = append(lines, "Total ↓"+mbps(down)+" ↑"+mbps(up)+unit)
		return strings.Join(lines, "\n")
	}
	leanest := build(state, false, "")
	for _, t := range []string{
		build("net-merge · "+state, true, " Mbps"),
		build(state, true, " Mbps"),
		build(state, false, " Mbps"),
		leanest,
	} {
		if utf16Len(t) <= tooltipMax {
			return t
		}
	}
	return shorten(leanest, tooltipMax)
}

// shortName keeps adapter names short enough for the tooltip ("Ethernet 3" -> "Eth 3").
var shortNamer = strings.NewReplacer("Ethernet", "Eth", "Wi-Fi", "WiFi", "Local Area Connection", "LAN", "Cellular", "Cell")

func shortName(n string) string { return shortNamer.Replace(n) }

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// mbps formats bytes/s as Mbit/s compactly: one decimal below 10, whole numbers above.
func mbps(bytesPerSec float64) string { return Mbps(bytesPerSec) }

// Mbps writes a rate the way the tray does, for other places that show one.
func Mbps(bytesPerSec float64) string {
	m := bytesPerSec * 8 / 1e6
	if m < 9.95 {
		return fmt.Sprintf("%.1f", m)
	}
	return fmt.Sprintf("%.0f", m)
}

// shorten cuts s to at most n UTF-16 units (what Windows counts), ending in an ellipsis.
func shorten(s string, n int) string {
	if utf16Len(s) <= n {
		return s
	}
	units := 0
	for i, r := range s {
		w := utf16.RuneLen(r)
		if units+w > n-1 {
			return s[:i] + "…"
		}
		units += w
	}
	return s
}

// saveSetting changes one saved tray choice and leaves the others as they are.
func (u *trayUI) saveSetting(set func(*state.Settings)) error {
	s, _ := state.LoadSettings(u.stateDir) // a broken file is replaced
	set(&s)
	return state.SaveSettings(u.stateDir, s)
}

// coolTip explains the opt-in. A phone is always checked for internet gently and kept off light
// traffic when another link is as fast; this box only adds the slowdown, which costs speed.
func coolTip(mbitPerSec float64) string {
	return "Off: a phone hotspot keeps its full speed. Ticked: after 3 minutes of heavy use a phone hotspot is held at " +
		limitText(mbitPerSec) + " until it has had a rest, so it stays cooler. Remembered after a restart."
}

// limitPresets are the caps offered in each adapter's submenu, in Mbit/s.
var limitPresets = []float64{1, 2, 5, 10, 20, 50, 100}

type limitClick struct {
	row        int
	name       string // set by `net-merge limit`, which knows the adapter by name, not row
	mbitPerSec float64
}

func limitLabel(mbitPerSec float64) string {
	if mbitPerSec == math.Trunc(mbitPerSec) {
		return fmt.Sprintf("%.0f", mbitPerSec)
	}
	return fmt.Sprintf("%.1f", mbitPerSec)
}

// limitText is a cap as the menu and status line show it, e.g. "12.5 Mbit/s".
func limitText(mbitPerSec float64) string {
	return limitLabel(mbitPerSec) + " Mbit/s"
}

func limitTip(mbitPerSec float64) string {
	if mbitPerSec <= 0 {
		return "No cap: the adapter may use its full speed."
	}
	return "Cap this adapter at " + limitText(mbitPerSec) +
		" for downloads and uploads, across all of its flows. Takes effect immediately."
}

// showLimit ticks the cap the adapter shown in row is using.
func (u *trayUI) showLimit(row int, mbitPerSec float64) {
	tick := func(it *menuItem, want bool) {
		if it != nil && it.Checked() != want {
			if want {
				it.Check()
			} else {
				it.Uncheck()
			}
		}
	}
	tick(u.limitUnlim[row], mbitPerSec <= 0)
	for i, it := range u.limitPreset[row] {
		tick(it, math.Abs(limitPresets[i]-mbitPerSec) < 0.01)
	}
}

// applyLimit caps the adapter with this name; 0 removes the cap. It runs on the menu goroutine,
// so the checkmarks can be updated right away instead of on the next refresh.
func (u *trayUI) applyLimit(name string, mbitPerSec float64) {
	if name == "" {
		return
	}
	u.sched.SetLimit(name, mbitPerSec)
	if err := state.SaveLimits(u.stateDir, u.sched.Limits()); err != nil {
		u.lastErr = "speed limit: " + err.Error()
		logx.Printf("error: %v\n", err)
	}
	for i, n := range u.rowNames {
		if n == name {
			u.showLimit(i, mbitPerSec)
		}
	}
}

// refreshSpeed keeps the speed beside the icon current, if Show Speed is ticked.
func (u *trayUI) refreshSpeed(on bool, live []engine.SlotStats) {
	down, up := "", ""
	if u.speedItem != nil && u.showSpeed {
		if d, p, ok := speedNow(on, live, defaultAddr); ok {
			down, up = mbps(d), mbps(p)
		}
	}
	if key := fmt.Sprint(on, down, " ", up); key != u.lastSpeed {
		setTraySpeed(down, up, on)
		u.lastSpeed = key
	}
}

// speedNow is the traffic to show: every adapter together while merging, else the default adapter's.
func speedNow(on bool, live []engine.SlotStats, defaultAddr func() string) (down, up float64, ok bool) {
	if on {
		for _, s := range live {
			down, up = down+s.LinkIn, up+s.LinkOut
		}
		return down, up, true
	}
	if addr := defaultAddr(); addr != "" {
		for _, s := range live {
			if s.IP == addr || s.IP6 == addr {
				return s.LinkIn, s.LinkOut, true
			}
		}
	}
	return 0, 0, false
}

// defaultAddr is the local address the system would use for the internet, so the default adapter's.
// Connecting a UDP socket only picks the route: nothing is sent.
func defaultAddr() string {
	for _, target := range []string{"1.1.1.1:53", "[2606:4700:4700::1111]:53"} {
		if c, err := net.Dial("udp", target); err == nil {
			addr := c.LocalAddr().(*net.UDPAddr).IP.String()
			c.Close()
			return addr
		}
	}
	return ""
}

// speedClicks is nil, which never fires in a select, where there is no Show Speed box.
func (u *trayUI) speedClicks() <-chan struct{} {
	if u.speedItem == nil {
		return nil
	}
	return u.speedItem.ClickedCh
}

func (u *trayUI) syncTunnels() {
	if u.tunnels != nil {
		u.tunnels.SyncNow()
	}
}

func (u *trayUI) notifyTunRefresh() {
	select {
	case u.tunRefresh <- struct{}{}:
	default:
	}
}

func setChecked(it *menuItem, want bool) {
	if it != nil && it.Checked() != want {
		if want {
			it.Check()
		} else {
			it.Uncheck()
		}
	}
}

func (u *trayUI) handleTunClick(act tunClick) {
	u.lastErr = ""
	switch act.kind {
	case tunClickMode:
		if _, err := setTunnelMode(u.stateDir, act.mode); err != nil {
			u.lastErr = "tunnel mode: " + err.Error()
			logx.Printf("error: %s\n", u.lastErr)
			return
		}
		u.syncTunnels()

	case tunClickDefault:
		id := ""
		if act.slot >= 0 && act.slot < maxTrayProfiles {
			id = u.profIDs[act.slot]
			if id == "" {
				return
			}
		}
		if _, err := setDefaultProfile(u.stateDir, id); err != nil {
			u.lastErr = "default profile: " + err.Error()
			logx.Printf("error: %s\n", u.lastErr)
			return
		}
		u.syncTunnels()

	case tunClickProfDefault:
		if act.slot < 0 || act.slot >= maxTrayProfiles || u.profIDs[act.slot] == "" {
			return
		}
		if _, err := setDefaultProfile(u.stateDir, u.profIDs[act.slot]); err != nil {
			u.lastErr = "default profile: " + err.Error()
			logx.Printf("error: %s\n", u.lastErr)
			return
		}
		u.syncTunnels()

	case tunClickAdapterProf:
		if act.row < 0 || act.row >= trayRows {
			return
		}
		adapter := u.rowNames[act.row]
		if adapter == "" {
			return
		}
		id := ""
		if act.slot >= 0 && act.slot < maxTrayProfiles {
			id = u.profIDs[act.slot]
			if id == "" {
				return
			}
		}
		if _, err := assignAdapterProfile(u.stateDir, adapter, id); err != nil {
			u.lastErr = "adapter profile: " + err.Error()
			logx.Printf("error: %s\n", u.lastErr)
			return
		}
		u.syncTunnels()

	case tunClickAdapterInst:
		if act.row < 0 || act.row >= trayRows {
			return
		}
		adapter := u.rowNames[act.row]
		if adapter == "" {
			return
		}
		if _, err := setAdapterInstances(u.stateDir, adapter, act.inst); err != nil {
			u.lastErr = err.Error()
			logx.Printf("error: %s\n", u.lastErr)
			go showTrayNotice("net-merge — Instances", err.Error(), true)
			return
		}
		u.syncTunnels()

	case tunClickProfRemove:
		if act.slot < 0 || act.slot >= maxTrayProfiles || u.profIDs[act.slot] == "" {
			return
		}
		if _, err := removeProfile(u.stateDir, u.profIDs[act.slot]); err != nil {
			u.lastErr = "remove profile: " + err.Error()
			logx.Printf("error: %s\n", u.lastErr)
			return
		}
		u.syncTunnels()

	case tunClickAddClipboard:
		txt, err := readClipboardText()
		if err != nil || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "vless://") {
			u.startAddDialog("")
			return
		}
		added, p, err := addProfileLink(u.stateDir, txt, "")
		if err != nil {
			u.lastErr = "add profile: " + err.Error()
			logx.Printf("error: %s\n", u.lastErr)
			go showTrayNotice("net-merge — Add Config Failed", err.Error(), true)
			return
		}
		u.syncTunnels()
		u.announceAddedProfile(added, p)

	case tunClickAddManual:
		initial := ""
		if txt, err := readClipboardText(); err == nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "vless://") {
			initial = strings.TrimSpace(txt)
		}
		u.startAddDialog(initial)

	case tunClickProfPin:
		if act.slot < 0 || act.slot >= maxTrayProfiles || u.profIDs[act.slot] == "" {
			return
		}
		id := u.profIDs[act.slot]
		adapterName := ""
		if act.pinRow >= 0 && act.pinRow < trayRows {
			adapterName = u.rowNames[act.pinRow]
		}
		adapters := append([]nics.Nic(nil), u.adapters...)
		u.startPinDialog(id, adapterName, act.useCA, adapters)
	}
}

func (u *trayUI) announceAddedProfile(added xray.Profile, p state.Profiles) {
	var notes []string
	notes = append(notes, fmt.Sprintf("Added %s (%s:%d).", profileDisplayName(added), added.Server, added.Port))
	if added.NeedsPin {
		notes = append(notes, "This link skips TLS verification (allowInsecure). Pin its certificate under:\nTunnel Profiles -> "+profileDisplayName(added)+" -> Pin Certificate")
	}
	if p.Mode == "" || p.Mode == state.ModeDirect {
		notes = append(notes, "Tunnel Mode is currently Direct. Pick All Adapters Profile and switch Tunnel Mode to Tunnel (or Mixed) to route traffic through it.")
	}
	if added.NeedsPin || p.Mode == "" || p.Mode == state.ModeDirect {
		msg := strings.Join(notes, "\n\n")
		go showTrayNotice("net-merge — Profile Added", msg, false)
	}
}

func (u *trayUI) startAddDialog(initialLink string) {
	if !u.dialogBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer u.dialogBusy.Store(false)
		link, name, ok, err := promptAddLink(initialLink)
		if err != nil {
			logx.Printf("error: add profile dialog: %v\n", err)
			showTrayNotice("net-merge — Add Config", err.Error(), true)
			return
		}
		if !ok {
			return
		}
		added, p, err := addProfileLink(u.stateDir, link, name)
		if err != nil {
			logx.Printf("error: add profile: %v\n", err)
			showTrayNotice("net-merge — Invalid VLESS Link", err.Error(), true)
			return
		}
		u.syncTunnels()
		u.notifyTunRefresh()
		u.announceAddedProfile(added, p)
	}()
}

func (u *trayUI) startPinDialog(id, adapterName string, useCA bool, adapters []nics.Nic) {
	if !u.pinBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer u.pinBusy.Store(false)
		p, err := state.LoadProfiles(u.stateDir)
		if err != nil {
			showTrayNotice("net-merge — Pin Certificate", err.Error(), true)
			return
		}
		pr, ok := p.Get(id)
		if !ok {
			showTrayNotice("net-merge — Pin Certificate", "Profile no longer exists.", true)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		certs, err := fetchProfileCerts(ctx, pr, adapterName, adapters)
		if err != nil {
			logx.Printf("error: fetch cert for %s: %v\n", pr.Server, err)
			showTrayNotice("net-merge — Pin Certificate Failed", fmt.Sprintf("Could not read certificate from %s:%d:\n%v", pr.Server, pr.Port, err), true)
			return
		}
		pick := 0
		role := "server certificate"
		if useCA {
			if len(certs) < 2 || !certs[1].IsCA {
				showTrayNotice("net-merge — Pin Certificate", "The server did not present an issuer CA certificate. Pin the server certificate instead.", true)
				return
			}
			pick = 1
			role = "issuer CA certificate"
		}
		if !confirmPinCert(pr, certs[pick], role) {
			return
		}
		if _, err := applyPinnedCert(u.stateDir, id, certs[pick].SHA256); err != nil {
			logx.Printf("error: save pin: %v\n", err)
			showTrayNotice("net-merge — Pin Certificate Failed", err.Error(), true)
			return
		}
		u.syncTunnels()
		u.notifyTunRefresh()
	}()
}

func (u *trayUI) refreshProfiles() {
	p, err := state.LoadProfiles(u.stateDir)
	if err != nil {
		if msg := err.Error(); msg != u.lastProfilesErr {
			u.lastProfilesErr = msg
			logx.Printf("warning: tray profiles: %v\n", err)
		}
		return
	}
	u.lastProfilesErr = ""

	var statuses []xray.Status
	var failures map[string]error
	var downloading bool
	var binErr error
	if u.tunnels != nil {
		statuses = u.tunnels.Statuses()
		failures = u.tunnels.Failures()
		_, downloading, binErr = u.tunnels.BinaryStatus()
	}
	if binErr != nil {
		if msg := binErr.Error(); msg != u.lastBinaryWarn {
			u.lastBinaryWarn = msg
			logx.Printf("warning: xray binary: %v\n", binErr)
		}
	} else {
		u.lastBinaryWarn = ""
	}

	mode := p.Mode
	if mode == "" {
		mode = state.ModeDirect
	}
	modeTitle := "Tunnel Mode: " + tunnelModeLabel(mode)
	if downloading {
		modeTitle = "Tunnel Mode: Getting Xray…"
	} else if binErr != nil && mode != state.ModeDirect {
		modeTitle = "Tunnel Mode: Xray Error"
	}
	if modeTitle != u.lastModeTitle {
		u.tunnelModeMenu.SetTitle(modeTitle)
		u.lastModeTitle = modeTitle
	}
	setChecked(u.modeDirect, mode == state.ModeDirect)
	setChecked(u.modeTunnel, mode == state.ModeTunnel)
	setChecked(u.modeMixed, mode == state.ModeMixed)

	defTitle := "All Adapters Profile: None"
	if p.DefaultProfile != "" {
		if defPr, ok := p.Get(p.DefaultProfile); ok {
			defTitle = "All Adapters Profile: " + shorten(profileDisplayName(defPr), 26)
			if defPr.NeedsPin {
				defTitle += " (NEEDS PIN)"
			}
		}
	}
	if defTitle != u.lastDefaultTitle {
		u.defaultProfMenu.SetTitle(defTitle)
		u.lastDefaultTitle = defTitle
	}
	setChecked(u.defaultNone, p.DefaultProfile == "")

	empty := len(p.Profiles) == 0
	if u.lastEmptyShown == nil || *u.lastEmptyShown != empty {
		if empty {
			u.profilesEmpty.Show()
		} else {
			u.profilesEmpty.Hide()
		}
		u.lastEmptyShown = &empty
	}

	var slotTitles [maxTrayProfiles]string
	for j := 0; j < maxTrayProfiles; j++ {
		if j >= len(p.Profiles) {
			u.profIDs[j] = ""
			if u.lastProfShown[j] {
				u.defaultSlots[j].Hide()
				u.profSub[j].Hide()
				u.lastProfShown[j] = false
			}
			continue
		}
		pr := p.Profiles[j]
		u.profIDs[j] = pr.ID
		isDef := pr.ID == p.DefaultProfile
		slotTitle := profileMenuTitle(pr, isDef)
		slotTitles[j] = slotTitle
		infoLine := profileInfoLine(pr)

		if !u.lastProfShown[j] || slotTitle != u.lastProfTitles[j] {
			u.defaultSlots[j].SetTitle(slotTitle)
			u.profSub[j].SetTitle(slotTitle)
			u.lastProfTitles[j] = slotTitle
		}
		if !u.lastProfShown[j] || infoLine != u.lastProfInfos[j] {
			u.profInfo[j].SetTitle(infoLine)
			u.lastProfInfos[j] = infoLine
		}
		isTLS := pr.Security == "tls"
		if u.lastProfTLS[j] == nil || *u.lastProfTLS[j] != isTLS {
			if isTLS {
				u.profPinMenu[j].Enable()
			} else {
				u.profPinMenu[j].Disable()
			}
			u.lastProfTLS[j] = &isTLS
		}
		for row := 0; row < trayRows; row++ {
			name := u.rowNames[row]
			if name == "" {
				if u.lastProfPinShown[j][row] {
					u.profPinAdapter[j][row].Hide()
					u.lastProfPinShown[j][row] = false
				}
			} else {
				label := "Via " + shorten(state.AdapterLabel(name, u.prefs.Aliases), 28)
				if label != u.lastPinAdapters[row] || !u.lastProfShown[j] {
					u.profPinAdapter[j][row].SetTitle(label)
				}
				if !u.lastProfPinShown[j][row] {
					u.profPinAdapter[j][row].Show()
					u.lastProfPinShown[j][row] = true
				}
			}
		}
		setChecked(u.defaultSlots[j], isDef)
		if !u.lastProfShown[j] {
			u.defaultSlots[j].Show()
			u.profSub[j].Show()
			u.lastProfShown[j] = true
		}
	}
	for row := 0; row < trayRows; row++ {
		if u.rowNames[row] == "" {
			u.lastPinAdapters[row] = ""
		} else {
			u.lastPinAdapters[row] = "Via " + shorten(state.AdapterLabel(u.rowNames[row], u.prefs.Aliases), 28)
		}
	}

	for i := 0; i < trayRows; i++ {
		adapter := u.rowNames[i]
		if adapter == "" {
			continue
		}
		tunSummary := adapterTunnelSummary(adapter, p, statuses, failures)
		if tunSummary != u.lastAdapterTun[i] {
			u.adapterTunStatus[i].SetTitle(tunSummary)
			u.lastAdapterTun[i] = tunSummary
		}

		a, hasExplicit := p.Assignments[adapter]
		setChecked(u.adapterDefault[i], !hasExplicit)
		for j := 0; j < maxTrayProfiles; j++ {
			if j >= len(p.Profiles) {
				if u.lastAdapterSlotShown[i][j] {
					u.adapterProfSlots[i][j].Hide()
					u.lastAdapterSlotShown[i][j] = false
					u.lastAdapterSlotTitle[i][j] = ""
				}
				continue
			}
			if !u.lastAdapterSlotShown[i][j] || slotTitles[j] != u.lastAdapterSlotTitle[i][j] {
				u.adapterProfSlots[i][j].SetTitle(slotTitles[j])
				u.lastAdapterSlotTitle[i][j] = slotTitles[j]
			}
			if !u.lastAdapterSlotShown[i][j] {
				u.adapterProfSlots[i][j].Show()
				u.lastAdapterSlotShown[i][j] = true
			}
			setChecked(u.adapterProfSlots[i][j], hasExplicit && a.Profile == u.profIDs[j])
		}
		inst := 1
		if hasExplicit && a.Instances > 0 {
			inst = a.Instances
		}
		instTitle := fmt.Sprintf("Instances: %dx", inst)
		if instTitle != u.lastAdapterInst[i] {
			u.adapterInstParent[i].SetTitle(instTitle)
			u.lastAdapterInst[i] = instTitle
		}
		for k, preset := range instancePresets {
			setChecked(u.adapterInstItems[i][k], inst == preset)
		}
	}
}
