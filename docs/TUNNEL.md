# Tunnel mode: one Xray instance per adapter

By default net-merge sends each connection out of one adapter directly. In **tunnel mode** each
adapter instead carries its connections through its own [Xray-core](https://github.com/XTLS/Xray-core)
tunnel (VLESS), so every connection, whichever adapter it took, leaves from your server's address.

```
 apps -> TUN -> net-merge scheduler -+-> Xray #1 (bound to Wi-Fi)     --VLESS--> your server
                                     +-> Xray #2 (bound to Ethernet)  --VLESS--> your server
                                     +-> Xray #3 (bound to a phone)   --VLESS--> your server
```

Like the rest of net-merge, one connection stays on one adapter: speed comes from running many
connections at once, not from splitting one. Tunnel mode does not change that.

## Set up

### From the tray menu (GUI)

1. Copy a `vless://...` share link and click **Tunnel Profiles → Add Config from Clipboard** (or **Add Config (Type / Name)...**).
2. If the profile shows `[NEEDS PIN]`, open **Tunnel Profiles → `<profile>` → Pin Certificate** (via Default Route or a specific adapter), review the SHA-256 fingerprint, and confirm.
3. Choose **All Adapters Profile** to use one config everywhere, or open an individual adapter's submenu to pick its profile and **Instances** (`1x`–`8x`).
4. Switch **Tunnel Mode** to **Tunnel (All Adapters)** or **Mixed (Assigned Only)**.

### From the CLI

```
net-merge profile add "vless://<id>@server.example:443?security=tls&sni=...#name"
net-merge profile default <profile id>
net-merge profile mode tunnel
net-merge tray            # or: net-merge run / net-merge socks
```

The first start downloads Xray (v26.11.9) and checks it against a SHA-256 built into net-merge. To use
your own build, pass `-xray /path/to/xray`. Changes made with `net-merge profile` reach a running
net-merge within a few seconds.

Modes: `direct` (default, as before), `tunnel` (every adapter through its tunnel, nothing leaves
directly), `mixed` (only adapters with a profile; `net-merge profile assign <adapter> <id>`).
Several instances per adapter, for networks that throttle each connection:
`net-merge profile assign "Wi-Fi" <id> -instances 3`.

## Links that skip certificate verification

Xray-core removed `allowInsecure` in 2026 and now refuses a config that contains it. A share link with
`allowInsecure=1` (often used when `sni=` is a borrowed host name that is not the server's own) is
therefore imported as a profile that **cannot start until you pin the server's certificate**:

```
net-merge profile pin <id> -adapter "Wi-Fi"
```

It connects, shows the certificate chain and fingerprints, and pins one after you confirm. Compare the
fingerprint with the one your server's operator gives you. A pin on the server's own certificate stops
working when it is renewed; run the command again then (or use `-ca` to pin the issuer instead).

## What it does for you, and what it will not do

- **Fails closed.** If an adapter's tunnel cannot run (unpinned profile, missing Xray, the server
  name cannot be resolved), that adapter carries nothing. It never silently falls back to a direct
  connection. Other adapters keep working.
- **Self-heals.** A crashed Xray is restarted (1 s, doubling to 1 min) and its adapter is skipped
  meanwhile. Xray children are killed if net-merge dies (Linux, Windows) or exits.
- **DNS goes through the tunnel**, to `1.1.1.1` by default. Apps normally ask the router's private
  address, which the far end of a tunnel cannot use.
- **Secrets stay put.** `profiles.json` is readable by you only; ids and keys are removed from logs and
  error messages; each Xray gets a random loopback port and password and its config on stdin, never a file.
- The server's host name is looked up through each adapter (1.1.1.1, 8.8.8.8, 9.9.9.9) before Xray
  starts. If a network blocks those, the adapter fails closed with that reason.

Not done yet: IPv6 through the tunnel is whatever the adapter and server give you; only VLESS over
TCP with TLS or REALITY is supported (no WebSocket/gRPC/XHTTP, vmess, trojan or subscriptions).

## Testing

```
go test ./...                                     # fake Xray, no network
NETMERGE_XRAY_BIN=/path/to/xray go test ./internal/engine -run RealXray -v   # real Xray, Linux
NETMERGE_NET_TESTS=1 go test ./internal/xray -run RealDownload -v            # the pinned download
```
