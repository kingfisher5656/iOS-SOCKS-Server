# What

A simple HTTP/SOCKS proxy designed to run on Pythonista on iOS, letting you fake-tether your devices to a phone. 

# Installation

- Install Pythonista from the [App Store](https://apps.apple.com/us/app/pythonista-3/id1085978097). It's a paid app, but it's worth every penny if you are a power user.
- Download the code from [GitHub](https://github.com/nneonneo/iOS-SOCKS-Server/archive/master.zip).
- Open the Files app, navigate to Downloads, and tap on the zip file to uncompress it.
- Move the resulting `iOS-SOCKS-Server` folder to the Pythonista iCloud directory
- Open Pythonista, navigate to iCloud, `iOS-SOCKS-Server` and open the `socks5.py` script.
- Optionally, you can tap on the wrench and select `Shortcuts...` to add the script to your home screen. 
- The script also runs in [a-Shell](https://apps.apple.com/app/a-shell/id1473805438): `cd` into the folder and run `python3 socks5.py`.

# Configuration

The proxy can be used in a few different configurations, and you may need to update the configuration block at the top of `socks5.py` to suit your needs.

If you want to connect your phone to a VPN, and tunnel all proxied traffic through that VPN, set `USE_PHONE_VPN = True` and `USE_SYSTEM_DNS = True`. Otherwise, set `USE_PHONE_VPN = False`.

For connectivity, you have a few options:

- If you are able to enable tethering, this is the simplest option. Turn on tethering, connect all your devices to the hotspot, and configure them to use the proxy (see below for platform-specific instructions). Set `PROXY_HOST = "172.20.10.1"` (the default).
- You can connect all devices (phone + clients) to the same WiFi network. Set `PROXY_HOST` to the phone's WiFi address and set `USE_SYSTEM_DNS = False`. This proxy will route outgoing proxied traffic to the cell network even though the WiFi network has priority.
    - You can also create an ad-hoc (computer-to-computer) network and connect all devices to that, if no ambient WiFi is available.

`OUTGOING_ROUTING` decides how the proxy's own connections pick a network. The default, `"auto"`, picks `"pinned"` when clients reach the proxy over the phone's WiFi address (every connection is bound to the cellular address, or to a full-tunnel VPN with `USE_PHONE_VPN`), and `"system"` otherwise, for example over the hotspot (iOS routes each connection, exactly as it does for other apps).

`LISTEN_HOST = "auto"` (the default) makes the proxy listen only on the hotspot or WiFi address shown at startup. Start the script after your devices have joined the hotspot, so that it can find that address: if it finds neither address, it falls back to listening on every interface and says so at startup. Set `LISTEN_HOST = "0.0.0.0"` to always listen on every interface.

# Tailscale

If the Tailscale app is on in the phone, tethered devices can reach your tailnet through the proxy: tailnet devices by address (`100.x.y.z`, `fd7a:115c:a1e0::…`) or MagicDNS name, subnet routes, and your exit node if you select one. The devices don't need Tailscale installed. (If a device can run Tailscale itself, installing it there gives it its own identity and full access, and is usually better.)

- Use Personal Hotspot, and keep `OUTGOING_ROUTING` at `"auto"` or `"system"`. In `"pinned"` mode tailnet devices are not reachable. You can turn Tailscale on or off while the proxy runs.
- Make the client send hostnames to the proxy, so that the phone resolves MagicDNS names:
    - curl: `curl --socks5-hostname 172.20.10.1:9876 http://my-nas/` (or `-x socks5h://172.20.10.1:9876`)
    - Firefox: tick "Proxy DNS when using SOCKS v5". Chrome does this by default, and the HTTP proxy always does.
    - SSH: `ssh -o ProxyCommand='nc -X 5 -x 172.20.10.1:9876 %h %p' user@my-nas`
- The PAC file sends tailnet names (`TAILNET_DNS_SUFFIXES`), bare names such as `my-nas` (`PLAIN_HOSTNAMES_VIA_PHONE`) and tailnet addresses to the proxy. It sends private addresses (`10.x`, `172.16–31.x`, `192.168.x`) `DIRECT`, so add any subnet routes you use to `TAILNET_ROUTES`, for example `TAILNET_ROUTES = ["192.168.1.0/24"]`.
- Names under `TAILNET_DNS_SUFFIXES`, and bare names, are always resolved by the phone's own resolver, where MagicDNS answers, even with `USE_SYSTEM_DNS = False`. Add any split-DNS domains you use in Tailscale to that list.

Things to know:

- On the tailnet, tethered devices act as your phone: your phone's access rules apply, and tailnet devices cannot connect to them.
- The proxy has no password: anyone on your hotspot can reach your tailnet through it. Keep `LISTEN_HOST = "auto"` and check that the startup message doesn't say "Listening on all interfaces": listening on every interface also offers the proxy to other tailnet devices.
- Only TCP (and SOCKS UDP, for the few clients that support it) goes through the proxy, so `ping` to tailnet devices won't work.
- With an exit node selected, proxied traffic goes through the exit node. A Tailscale bug ([tailscale/tailscale#15352](https://github.com/tailscale/tailscale/issues/15352)) can stop tethered devices' *direct* (non-proxied) traffic while an exit node is selected.

# Running

- Connect your devices to the same WiFi network as your phone. If there's no suitable network, you can create a computer-to-computer (ad-hoc) network using your laptop and connect to it with your phone.
- Open the home screen shortcut (if you made one), or open the `socks5.py` script in Pythonista and hit Run. 
- Point your devices at the PAC URL (also called script URL, script address, etc.), or configure them to use the SOCKS proxy listed.
    - For iOS devices: open Settings, tap on Wi-Fi, tap on the (i) icon next to the network, scroll down to HTTP Proxy, tap on Configure Proxy, select Automatic, and enter the PAC URL as displayed in Pythonista in the URL field (the URL will look like http://123.123.123.123:8080/wpad.dat).
    - For macOS: open System Preferences -> Network, click on Wi-Fi, hit Advanced..., and under Proxies check SOCKS Proxy and set the host:port to the SOCKS Address as displayed in Pythonista (this will be of the form 123.123.123.123:9876).
        - If you are using an ad-hoc Wi-Fi network (i.e. Wi-Fi menu -> Create Network), you will need to do some extra setup here. Under the TCP/IP tab, copy the existing 169.254.y.z IPv4 address, then switch Configure IPv4 to Manually, enter the 169.254.y.z IP address in both IPv4 Address and Router, and enter 255.255.0.0 as Subnet Mask. Under the DNS tab, add 169.254.y.z to the DNS Servers list.
        - Make sure you set proxy settings in any other application that is not using the system proxy settings.
    - For Windows or Linux, please follow the appropriate instructions for configuring a proxy on your system. It is recommended that you use the PAC URL if possible (also called a setup script or automatic configuration script).
        - On Windows, you may consider using the [SSTap](https://sourceforge.net/projects/sstap/) project to force all connections to go through the proxy. Disclaimer: this project does not have any affiliation with SSTap and cannot provide support for any issues that arise from its use.
    - For Android: open Settings, Wi-Fi, select your network, expand the Advanced Settings, change the proxy setting to Manual, and enter the host and port for the *HTTP proxy*. Note that SOCKS proxy support on Android is limited, even when using the PAC URL, so the HTTP proxy is recommended.
        - Many applications on Android do not respect proxy settings, unfortunately, and in those cases you will have to configure the apps manually or use an app like Proxifier to force apps to use the proxy.

# Why

Recently, while travelling, I found out that Google Fi doesn't support tethering on iOS (I guess it's a feature they want to keep Android-exclusive or something?). Since my phone has a nice, fast, unblocked connection, I wanted to let my computer access it too.

I previously wrote [Socks5-iOS](https://github.com/nneonneo/socks5-ios) for doing exactly this, but it turned out to be quite cumbersome to deploy and modify. Plus, the app expires frequently (if you don't have an iOS developer account), which makes it annoying if you need it in a pinch. Enter Pythonista - an App Store app which puts a complete Python interpreter on iOS.

This script can be used to implement a functional alternative to tethering, which I refer to fake-tethering. Fake-tethering has some substantial advantages over standard iOS tethering. It works even when carriers ban tethering, and it bypasses limits set on tethering speed since all connections originate from the phone.

While it's easiest to use this with websites, it's actually possible to tunnel any TCP connection over a SOCKS proxy. For example, here's how you would proxy an SSH connection:

`ssh -o ProxyCommand='nc -X 5 -x <IP>:9876 %h %p' user@host`

# Troubleshooting

## Doesn't work with an ad-hoc network on macOS

macOS appears to incorrectly assess the Internet as unreachable with an ad-hoc network, even if a proxy is configured. A workaround for this, tested on macOS 10.14, is described under [issue #1](https://github.com/nneonneo/iOS-SOCKS-Server/issues/1#issuecomment-583989079).
