# iOS-SOCKS-Server

A lightweight HTTP/SOCKS5/WPAD tethering proxy for **a-Shell** and **a-Shell mini** on iOS. Share your iPhone's cellular connection (and optional Tailscale/VPN) with tethered devices without carrier tethering restrictions.

<br>

# Quick Install

## Tethering Host (iPhone)

### 1. Install [a-Shell](https://apps.apple.com/app/id1473805438) or [a-Shell mini](https://apps.apple.com/app/id1543537943) from the App Store

### 2. Open a-Shell, copy and paste this line, and press Enter

```sh
curl -fsSL https://raw.githubusercontent.com/kingfisher5656/iOS-SOCKS-Server/socks5-gui-dev/install.sh | sh
```

### 3. Add the Shortcut for your app

#### • a-Shell: [Add a-Shell Shortcut](https://www.icloud.com/shortcuts/416f29bed9e04221a324bd4e56fa2f7f)

#### • a-Shell mini: [Add a-Shell mini Shortcut](https://www.icloud.com/shortcuts/7f6c0d26b85d4e9c90be1032f12da9d5)
---

<br>

## Tethering Client

### 1. Install [Clash Mi](https://github.com/KaringX/clashmi/releases) or [sing-box](https://sing-box.sagernet.org/clients/)

### 2. Click a button below to add the profile

[![Clash Mi](https://img.shields.io/badge/Clash_Mi-15337F?style=for-the-badge)](https://kingfisher5656.github.io/iOS-SOCKS-Server/clash.html?branch=socks5-gui-dev)
[![sing-box](https://img.shields.io/badge/sing--box-15337F?style=for-the-badge)](https://kingfisher5656.github.io/iOS-SOCKS-Server/singbox.html?branch=socks5-gui-dev)

### 3. Turn on the VPN

---

<br>

# How to Use

## Connecting

### 1. Run the shortcut on your host iPhone

### 2. Connect to your iPhone hotspot on a client device with Clash Mi turned on

<br>

## Disconnecting

### 1. Turn off tethering (Personal Hotspot) on your iPhone

<br>

---

#### More Information (Dashboard, Commands, Configuration & Advanced Setup)

<small>Inspired by [BariStore](https://github.com/barismd/BariStore)'s a-Shell architecture: one-line install, built-in Web UI, silent-audio background keepalive, 1-tap Home Screen icon, and automatic socket recovery. Also supports **Pythonista** on iOS.</small>

##### Dashboard & Features

<small>Running `socks5` (or the Shortcut) opens the built-in dashboard inside a-Shell with:</small>

- <small>**1-tap Copy** for PAC URL, SOCKS5, and HTTP Proxy addresses</small>
- <small>**Silent-audio background keepalive** (mixed with other apps, no Now Playing hijacking) so you can switch apps or lock your screen while tethered devices stay connected</small>
- <small>**Auto-Stop Without Hotspot (on by default):** automatically pauses the proxy and releases background keepalive when Personal Hotspot turns off (so iOS can suspend a-Shell and save battery), and resumes both automatically once Hotspot is back on and a-Shell / a-Shell mini is in the foreground (toggle off in Settings for shared Wi-Fi mode)</small>
- <small>**Start in any order:** start `socks5` *before* or *after* devices join Personal Hotspot, and disconnect/reconnect without restarting</small>
- <small>**Live settings** saved to `~/Documents/.ios-socks/settings.json` — no editing Python files</small>
- <small>**Automatic socket recovery** if iOS ever suspends a-Shell during a phone call or interruption</small>
- <small>**1-click Clash Mi client setup** across **iOS, Android, macOS, Windows, and Linux**: built-in dashboard QR codes and a 1-click `Add to Clash Mi` page served directly from your iPhone at `http://172.20.10.1:8088/clash` (plus live YAML profile at `/clash.yaml`) with **proxy-first automatic fallback to direct internet** (when away from the hotspot or when `socks5` is stopped) and built-in `10.7.0.1` loopback for iOS sideloading (BariStore / SideStore / StikDebug)</small>
- <small>**1-tap Home Screen icon** (via `.mobileconfig` Web Clip in Tools › Add to Home Screen, or a Shortcut)</small>

##### Commands

| <small>Command</small> | <small>Description</small> |
|---|---|
| <small>`socks5`</small> | <small>Start the proxy and open the built-in dashboard (or reopen it if already running).</small> |
| <small>`socks5 --cli`</small> | <small>Run in terminal-only mode without opening the in-app browser.</small> |
| <small>`socks5 status`</small> | <small>Show status, addresses, and live traffic of the running proxy.</small> |
| <small>`socks5 stop`</small> | <small>Cleanly stop the running proxy and release background audio.</small> |
| <small>`socks5 update`</small> | <small>Self-update from GitHub (validates before replacing; add `--force` to reinstall).</small> |
| <small>`socks5 --no-keepalive`</small> | <small>Run without silent-audio background keepalive.</small> |
| <small>`socks5 --no-hotspot-auto`</small> | <small>Keep proxy & keepalive running even when Personal Hotspot is off (use `--hotspot-auto` to force on).</small> |
| <small>`socks5 --routing auto\|system\|pinned`</small> | <small>Override outgoing routing mode for this run.</small> |
| <small>`socks5 --allow-all`</small> | <small>Listen on all interfaces without the local-client allowlist.</small> |

##### 1-Tap Home Screen Launch (Manual / Alternative)

- <small>**Profile (no Shortcut needed):** In the running dashboard, tap **Tools › Add to Home Screen › Install**, tap Allow in Safari, then **Settings › Profile Downloaded › Install**. Tapping the Home Screen icon launches a-Shell and runs `socks5` directly.</small>
- <small>**Custom Shortcut:** Create a Shortcut with a-Shell's **Execute Command** action (`socks5`, Show More › Open the app: **Yes**), then **ⓘ › Add to Home Screen**.</small>

##### Modes & Configuration

<small>Everything works out of the box with zero edits. You can change settings live in the dashboard, via CLI flags, or in the configuration block at the top of `socks5.py`:</small>

- <small>**Personal Hotspot (simplest, Tailscale works):** Turn on Personal Hotspot and run `socks5` (before or after connecting clients). `OUTGOING_ROUTING = "auto"` automatically chooses `"system"` routing so iOS routes each connection normally—cellular for the Internet, Tailscale for your tailnet.</small>
- <small>**Shared Wi-Fi / Ad-Hoc Wi-Fi fake-tethering:** Connect your phone and client devices to the same Wi-Fi network. `OUTGOING_ROUTING = "auto"` automatically chooses `"pinned"` mode, binding outgoing connections and DNS to cellular (`pdp_ip*`)—or to a full-tunnel phone VPN when `USE_PHONE_VPN = True`—even though Wi-Fi has priority.</small>
- <small>**Access control (`LISTEN_HOST = "auto"`):** Listens on `0.0.0.0` so Hotspot clients can connect before or after startup and survive Hotspot reconnects, while strictly allowing only local Hotspot (`172.20.10.0/24`), active Wi-Fi LAN subnets, link-local, and loopback peers. Connections arriving from Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) or the Internet are automatically rejected unless `--allow-all` / `LISTEN_HOST = "0.0.0.0"` is explicitly set.</small>

##### Tailscale

<small>If the Tailscale app is on in your phone, tethered devices can reach your tailnet through the proxy—tailnet IPs (`100.x.y.z`, `fd7a:115c:a1e0::…`), MagicDNS names, subnet routes, and exit nodes—without installing Tailscale on the tethered devices.</small>

- <small>Use Personal Hotspot and keep `OUTGOING_ROUTING` on `"auto"` or `"system"`. You can toggle Tailscale on or off while the proxy runs—no restart needed.</small>
- <small>Make sure clients send hostnames to the proxy so the phone resolves MagicDNS names:</small>
  - <small>**curl:** `curl --socks5-hostname 172.20.10.1:9876 http://my-nas/` (or `-x socks5h://172.20.10.1:9876`)</small>
  - <small>**Firefox:** enable *"Proxy DNS when using SOCKS v5"*. Chrome does this by default, and the HTTP proxy always resolves on the phone.</small>
  - <small>**SSH:** `ssh -o ProxyCommand='nc -X 5 -x 172.20.10.1:9876 %h %p' user@my-nas`</small>
- <small>**Subnet routes:** The PAC file sends private LAN addresses (`10.x`, `172.16–31.x`, `192.168.x`) `DIRECT`. Add any Tailscale subnet routes (e.g. `192.168.1.0/24`) in the dashboard's **Tailscale Subnet Routes** field (or `TAILNET_ROUTES` in `socks5.py`).</small>
- <small>**Things to know:**</small>
  - <small>Tethered devices inherit your phone's Tailscale identity and ACLs; only TCP (and SOCKS5 UDP) goes through the proxy (`ping` won't work).</small>
  - <small>With an exit node selected, proxied traffic goes through the exit node; a Tailscale bug ([tailscale/tailscale#15352](https://github.com/tailscale/tailscale/issues/15352)) can interrupt tethered devices' *direct* (non-proxied) traffic.</small>

##### Advanced Client Setup

###### Clash Mi (Live iPhone Page, QR Codes & OS Notes)

<small>[Clash Mi](https://github.com/KaringX/clashmi) routes all TCP + UDP/QUIC traffic (including Tailscale MagicDNS & subnet routes) through your iPhone across iOS, Android, macOS, Windows, and Linux using one always-on profile—automatically switching to `DIRECT` whenever the iPhone proxy is not reachable, switching back to `iPhone-SOCKS5` once it is, and keeping `10.7.0.1` loopback enabled for iOS sideloading (BariStore / SideStore / StikDebug) without switching profiles.</small>

- <small>**HTTPS Fallback (Quick Install button):** Imports the default `172.20.10.1:9876` Personal Hotspot profile over HTTPS from the [1-Click Import Page](https://kingfisher5656.github.io/iOS-SOCKS-Server/clash.html?branch=socks5-gui-dev) without needing to join Hotspot first. *(Shared Wi-Fi, custom ports, and custom Tailscale subnet routes require the live iPhone page below.)*</small>
- <small>**1-Click Setup Page (live from iPhone):** Connect to Personal Hotspot or shared Wi-Fi with `socks5` running, open `http://172.20.10.1:8088/clash` (or scan the **1-Click Page (Camera)** QR in the iPhone dashboard), and click **Add to Clash Mi (1-Click)**.</small>
- <small>**Scan inside Clash Mi:** Switch the dashboard QR to **Scan in Clash Mi**, then in Clash Mi tap **`+`** › **Scan QR Code** (imports `http://172.20.10.1:8088/clash.yaml` directly).</small>
- <small>**Activating:** Tap the save checkmark (**✓**), select **iPhone-SOCKS5**, and press **Connect**. On Windows, run Clash Mi as Administrator for full-device TUN mode (System Proxy mode works without elevation).</small>

###### sing-box (1.12+, with `interrupt_exist_connections`)

<small>[sing-box](https://sing-box.sagernet.org/clients/) (sing-box MT on iOS/macOS, SFA on Android, and desktop clients) mirrors the Clash Mi profile's routing, FakeIP DNS, Tailscale MagicDNS/subnet support, and automatic proxy/direct switching, and sets `interrupt_exist_connections: true` so existing long-lived connections are closed on switch for apps to reconnect over the newly active path. Because sing-box uses latency-based `urltest` (no priority-ordered `fallback` outbound), it switches automatically whenever the active path loses internet; if both paths work and `Auto` is on `direct`, you can manually pick `iPhone-SOCKS5` in the `Proxy` selector (which also interrupts existing connections). It intentionally omits the `10.7.0.1` loopback route (dropped by sing-box MT on iOS — use Clash Mi if you need loopback for sideloading).</small>

- <small>**HTTPS Fallback (Quick Install button):** Imports the default `172.20.10.1:9876` Personal Hotspot profile over HTTPS from the [sing-box 1-Click Import Page](https://kingfisher5656.github.io/iOS-SOCKS-Server/singbox.html?branch=socks5-gui-dev) without needing to join Hotspot first.</small>
- <small>**Live iPhone Endpoint:** Connect to Personal Hotspot or shared Wi-Fi with `socks5` running and open `http://172.20.10.1:8088/singbox` (or import `http://172.20.10.1:8088/singbox.json` directly).</small>

###### Native System Proxy / PAC (No Client App Needed)

<small>Point tethered devices at the **PAC URL**, **SOCKS5 Address**, or **HTTP Proxy Address** shown in the dashboard:</small>

- <small>**iOS / iPadOS:** Settings › Wi-Fi › **(i)** next to your hotspot/network › **Configure Proxy › Automatic** › paste the PAC URL (`http://172.20.10.1:8088/wpad.dat`).</small>
- <small>**macOS:** System Settings › Network › Wi-Fi › **Details… › Proxies** › enable **Automatic Proxy Configuration** (PAC URL) or **SOCKS Proxy** (`172.20.10.1:9876`). For an ad-hoc (computer-to-computer) Wi-Fi network: under TCP/IP copy the `169.254.y.z` address, switch Configure IPv4 to Manually, set IPv4 Address and Router to `169.254.y.z` with Subnet Mask `255.255.0.0`, and add `169.254.y.z` under DNS.</small>
- <small>**Windows / Linux:** Configure the system proxy with the PAC URL (`http://172.20.10.1:8088/wpad.dat`), or configure SOCKS5 (`172.20.10.1:9876`) / HTTP (`172.20.10.1:9877`). An HTTP-only PAC is also served at `http://172.20.10.1:8088/http.pac`.</small>
- <small>**Android:** Settings › Wi-Fi › network › Advanced › Proxy: **Manual** › enter the **HTTP Proxy** host and port (`172.20.10.1` and `9877`), as Android's system proxy has limited SOCKS5 support.</small>

##### Pythonista Installation (Alternative)

- <small>Install [Pythonista 3](https://apps.apple.com/us/app/pythonista-3/id1085978097) from the App Store.</small>
- <small>Download this repository as a zip, uncompress it in Files, and move the folder to Pythonista's iCloud directory.</small>
- <small>Open `socks5.py` and tap Run (optional: wrench › `Shortcuts...` to add a Home Screen shortcut).</small>

##### Troubleshooting

- <small>**Background audio / Keepalive:** Silent audio uses `AVAudioSessionCategoryPlayback` with `MixWithOthers`, so music, podcasts, and videos keep playing normally and no Now Playing widget appears. If a phone call or Bluetooth audio route change interrupts the audio engine, the 2-second watchdog automatically rebuilds and restarts it. If iOS ever suspends a-Shell anyway, the socket watchdog detects the interruption and automatically rebinds the SOCKS5, HTTP, WPAD, and Dashboard listeners.</small>
- <small>**Local Network permission on shared Wi-Fi:** If clients cannot connect over shared Wi-Fi, make sure **Settings › Privacy & Security › Local Network › a-Shell** (or **a-Shell mini**) is turned on.</small>
- <small>**Ad-hoc Wi-Fi on macOS:** macOS may incorrectly treat an ad-hoc network as offline even with a proxy set. See [issue #1](https://github.com/nneonneo/iOS-SOCKS-Server/issues/1#issuecomment-583989079) for a workaround.</small>
