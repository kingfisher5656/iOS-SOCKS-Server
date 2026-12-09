#!python3
# Socks5/HTTP Proxy server for Pythonista by @nneonneo
# Pretty statistics view and IPv6 support added by @philrosenthal

import ipaddress
import logging
import socket
import threading

from lib.socks5_server import AsyncSocks5Handler
from lib.http_proxy_server import AsyncHTTPProxyHandler
from lib.proxy_server import AsyncProxyServer
from lib.status import StatusMonitor

logging.basicConfig(level=logging.ERROR)

## Configuration
"""
Typical modes of operation:
- If you have a VPN turned on and want to send traffic via the VPN, set USE_PHONE_VPN = True, USE_SYSTEM_DNS = True.
  Otherwise, set USE_PHONE_VPN = False and USE_SYSTEM_DNS = False.
- If you are using tethering, connect all clients to the hotspot and set PROXY_HOST = "172.20.10.1".
- If you are connecting this phone and clients to some other WiFi network, set PROXY_HOST to this phone's address
  on that WiFi network and set USE_SYSTEM_DNS = False.
- To reach your Tailscale network (tailnet) from tethered devices, turn Tailscale on in the phone and keep
  OUTGOING_ROUTING = "auto" (or "system"). See the Tailscale section below and in the README.
"""

# IP over which the proxy will be available (default: iOS tethering IP; set to a WiFi IP address if this will be accessed over WiFi)
PROXY_HOST = "172.20.10.1"
# How outgoing connections choose a network:
#   "auto"   - "pinned" when clients reach the proxy over the phone's WiFi address,
#              "system" otherwise (for example over Personal Hotspot).
#   "system" - let iOS route each connection, exactly as it does for other apps. Tailscale
#              (tailnet devices, MagicDNS names, subnet routes, exit node) and other VPNs work;
#              everything else takes the phone's normal path, which is cellular while
#              Personal Hotspot is in use.
#   "pinned" - bind every connection to one detected address: the cellular address, or a
#              full-tunnel VPN's address if USE_PHONE_VPN is set. Use this when the phone and
#              its clients share a WiFi network but traffic must still leave over cellular.
#              Tailnet devices are not reachable in this mode.
OUTGOING_ROUTING = "auto"
# IP over which the proxy will attempt to connect to the Internet in "pinned" mode (will be autodetected from available networks)
CONNECT_HOST_IPV4 = "0.0.0.0"
CONNECT_HOST_IPV6 = None
# Time out connections after being idle for this long (in seconds)
IDLE_TIMEOUT = 1800
# Host to listen on. "auto" listens only on the address clients use (the hotspot or WiFi
# address shown at startup), or on all interfaces if neither is found. "0.0.0.0" listens on
# all interfaces, which also exposes the proxy to your tailnet and to anyone on the same WiFi.
LISTEN_HOST = "auto"
# Port numbers to listen on
SOCKS_PORT = 9876 # SOCKS5 server
HTTP_PORT = 9877 # HTTP Proxy server
WPAD_PORT = 8088 # WPAD proxy autodiscovery server

USE_PHONE_VPN = True
# VPNs tend to ship their own DNS resolvers; since iOS will send all traffic
# via the VPN by default, we can trust the system DNS if using the phone VPN.
USE_SYSTEM_DNS = USE_PHONE_VPN
CUSTOM_RESOLVERS = []

## Tailscale
# Names under these DNS suffixes are always resolved by the phone's own resolver, which is
# where Tailscale's MagicDNS answers, even when USE_SYSTEM_DNS is False. The PAC file also
# sends them to the proxy. Add any split-DNS domains you have configured in Tailscale.
TAILNET_DNS_SUFFIXES = ["ts.net", "beta.tailscale.net"]
# Treat bare names such as "nas" as MagicDNS short names: resolve them on the phone and
# send them to the proxy from the PAC file.
PLAIN_HOSTNAMES_VIA_PHONE = True
# Tailscale subnet routes you want to reach from tethered devices, e.g. ["192.168.1.0/24"].
# Only the PAC file needs these: it sends them to the proxy instead of DIRECT. (The phone
# already routes them through Tailscale if subnet routes are enabled in the Tailscale app.)
TAILNET_ROUTES = []

## End of configuration

# Try to keep the screen from turning off (iOS)
try:
    import console
    from objc_util import on_main_thread

    on_main_thread(console.set_idle_timer_disabled)(True)
except ImportError:
    pass


def is_globally_routable(ipv6_address):
    non_routable_networks = [
        "ff00::/8",  # Multicast address range
        "fe80::/10",  # Link-local address range
        "fc00::/7",  # Unique local address range
        "::/8",  # Unspecified address range
        "2001:db8::/32",  # Documentation address range
        "2001::/32",  # Teredo address range
        "2002::/16",  # 6to4 address range
        "ff02::/16",  # Link-local multicast address range
    ]
    for network in non_routable_networks:
        if ipaddress.ip_address(ipv6_address) in ipaddress.ip_network(network):
            return False
    return True


DEFAULT_RESOLVERS = [
    "1.0.0.1",
    "1.1.1.1",
    "8.8.8.8",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2001:4860:4860::8844",
]

if USE_SYSTEM_DNS:
    resolver = None
else:
    try:
        # TODO: configurable DNS (or find a way to use the cell network's own DNS)
        from dns import asyncresolver

        resolver = asyncresolver.Resolver(configure=False)
        resolver.nameservers += CUSTOM_RESOLVERS or DEFAULT_RESOLVERS
    except ImportError:
        # pip install dnspython
        print("Warning: dnspython not available; falling back to system DNS")
        resolver = None

# Tailscale gives each device an IPv4 address in 100.64.0.0/10 and an IPv6 address
# in fd7a:115c:a1e0::/48. Other VPNs (e.g. Cloudflare WARP) also use 100.64.0.0/10,
# so only the IPv6 prefix identifies Tailscale's tunnel.
TAILSCALE_IPV4 = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_IPV6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")


def iface_in(iface, network):
    """True if the interface entry holds an IP address inside `network`."""
    if iface.addr.family not in (socket.AF_INET, socket.AF_INET6):
        return False
    try:
        address = ipaddress.ip_address(iface.addr.address.split("%")[0])
    except ValueError:
        return False
    return address in network


if OUTGOING_ROUTING not in ("auto", "system", "pinned"):
    raise SystemExit(
        'OUTGOING_ROUTING must be "auto", "system" or "pinned", not %r'
        % (OUTGOING_ROUTING,)
    )

initial_output = ""
# "hotspot" or "wifi": how clients reach the proxy, if detected
proxy_iface_kind = None

try:
    # We want the WiFi address so that clients know what IP to use.
    # We want the non-WiFi (cellular?) address so that we can force network
    #  traffic to go over that network. This allows the proxy to correctly
    #  forward traffic to the cell network even when the WiFi network is
    #  internet-enabled but limited (e.g. firewalled)

    from collections import defaultdict

    from lib import ifaddrs

    routing_output = ""
    tailscale_output = ""
    ipv4_output = ""
    ipv6_output = ""

    interfaces = ifaddrs.get_interfaces()
    iftypes = defaultdict(list)

    # Tailscale's tunnel is the utun interface holding a Tailscale IPv6 address. It
    # is kept apart from other VPNs: it only carries tailnet traffic (unless an exit
    # node is selected), so pinning every connection to it would break the Internet.
    tailscale_names = {
        iface.name
        for iface in interfaces
        if iface.addr
        and iface.name.startswith("utun")
        and iface_in(iface, TAILSCALE_IPV6)
    }

    for iface in interfaces:
        if not iface.addr:
            continue
        if iface.name.startswith("lo"):
            continue
        # XXX implement better classification of interfaces
        if iface.name.startswith("en"):
            iftypes["en"].append(iface)
        elif iface.name.startswith("bridge"):
            iftypes["bridge"].append(iface)
        elif iface.name in tailscale_names:
            iftypes["tailscale"].append(iface)
        elif iface.name.startswith("utun"):
            iftypes["vpn"].append(iface)
        else:
            iftypes["cell"].append(iface)

    # A bridge or WiFi interface without an IPv4 address doesn't count
    hotspot_iface = next(
        (iface for iface in iftypes["bridge"] if iface.addr.family == socket.AF_INET),
        None,
    )
    wifi_iface = next(
        (iface for iface in iftypes["en"] if iface.addr.family == socket.AF_INET),
        None,
    )
    if hotspot_iface:
        initial_output = (
            "Assuming proxy will be accessed over hotspot (%s) at %s\n"
            % (hotspot_iface.name, hotspot_iface.addr.address)
        )
        PROXY_HOST = hotspot_iface.addr.address
        proxy_iface_kind = "hotspot"
    elif wifi_iface:
        initial_output += (
            "Assuming proxy will be accessed over WiFi (%s) at %s\n"
            % (wifi_iface.name, wifi_iface.addr.address)
        )
        PROXY_HOST = wifi_iface.addr.address
        proxy_iface_kind = "wifi"
    else:
        initial_output += (
            "Warning: could not get WiFi address; assuming %s\n" % PROXY_HOST
        )

    if OUTGOING_ROUTING == "auto":
        # Pinning is only needed to keep traffic off the phone's own WiFi
        OUTGOING_ROUTING = "pinned" if proxy_iface_kind == "wifi" else "system"
        routing_mode = "auto -> " + OUTGOING_ROUTING
    else:
        routing_mode = OUTGOING_ROUTING
    if OUTGOING_ROUTING == "system":
        routing_output = (
            "Outgoing connections are routed by iOS, like any other app's "
            "(OUTGOING_ROUTING: %s)\n" % routing_mode
        )
    else:
        routing_output = (
            "Outgoing connections are pinned to one interface "
            "(OUTGOING_ROUTING: %s)\n" % routing_mode
        )

    # Show the tailnet IPv4 address if there is one, else the IPv6 one
    tailscale_iface = next(
        (iface for iface in iftypes["tailscale"] if iface_in(iface, TAILSCALE_IPV4)),
        None,
    ) or next(
        (iface for iface in iftypes["tailscale"] if iface_in(iface, TAILSCALE_IPV6)),
        None,
    )
    if tailscale_iface and OUTGOING_ROUTING == "system":
        tailscale_output = (
            "Tailscale is on (%s at %s): tailnet devices are reachable through the proxy\n"
            % (tailscale_iface.name, tailscale_iface.addr.address)
        )
    elif tailscale_iface:
        tailscale_output = (
            "Tailscale is on (%s at %s), but tailnet devices are not reachable in pinned "
            'mode; set OUTGOING_ROUTING = "system" to reach them\n'
            % (tailscale_iface.name, tailscale_iface.addr.address)
        )
    elif OUTGOING_ROUTING == "system":
        tailscale_output = (
            "Tailscale not detected; if you turn it on, the proxy will use it "
            "without a restart\n"
        )

    if OUTGOING_ROUTING == "pinned" and iftypes["vpn"] and USE_PHONE_VPN:
        ipv4_output += "VPN use enabled (change with USE_PHONE_VPN)\n"
        new_ifaces = []
        new_ifaces.extend(iftypes["vpn"])
        new_ifaces.extend(iftypes["cell"])
        iftypes["cell"] = new_ifaces

    if OUTGOING_ROUTING == "pinned" and iftypes["cell"]:
        iface_ipv4 = next(
            (iface for iface in iftypes["cell"] if iface.addr.family == socket.AF_INET),
            None,
        )
        iface_ipv6 = None

        is_vpn = iface_ipv4 and iface_ipv4.name.startswith("utun")

        if iface_ipv4:
            iface_ipv4.addr.address
            ipv4_output += "Will connect to IPv4 servers over interface %s at %s\n" % (
                iface_ipv4.name,
                iface_ipv4.addr.address,
            )
            CONNECT_HOST_IPV4 = iface_ipv4.addr.address

            # Create a list of all IPv6 addresse that are globally routable and match the IPv4 interface
            iface_ipv6_list = [
                iface
                for iface in iftypes["cell"]
                if iface.addr.family == socket.AF_INET6
                and iface.addr.address
                and (is_globally_routable(iface.addr.address) if not is_vpn else True)
                and iface.name == iface_ipv4.name
            ]

            # Select the last IPv6 address to select the temporary address for reduced tracking
            iface_ipv6 = iface_ipv6_list[-1] if iface_ipv6_list else None

        if iface_ipv6 is None and not is_vpn:
            # Create a list of all IPv6 addresses that are globally routable
            iface_ipv6_list = [
                iface
                for iface in iftypes["cell"]
                if iface.addr.family == socket.AF_INET6
                and iface.addr.address
                and is_globally_routable(iface.addr.address)
            ]

            # Select the last IPv6 address to select the temporary address for reduced tracking
            iface_ipv6 = iface_ipv6_list[-1] if iface_ipv6_list else None

        if iface_ipv6:
            iface_ipv6.addr.address
            ipv6_output += "Will connect to IPv6 servers over interface %s at %s\n" % (
                iface_ipv6.name,
                iface_ipv6.addr.address,
            )
            # Test IPv6 connectivity
            try:
                test_socket = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                test_socket.settimeout(5)
                test_socket.bind((iface_ipv6.addr.address, 0))
                test_socket.connect(("2606:4700:4700::1111", 80))
                test_socket.close()
                CONNECT_HOST_IPV6 = iface_ipv6.addr.address
            except Exception as e:
                ipv6_output += (
                    "Failed to connect to 2606:4700:4700::1111 over IPv6 due to: %s\n"
                    % str(e)
                )
                CONNECT_HOST_IPV6 = None
            finally:
                test_socket.close()

    initial_output += routing_output + tailscale_output + ipv4_output + ipv6_output
except Exception as e:
    logging.error("Address detection failed: %s: %s", type(e).__name__, e)
    import traceback

    traceback.print_exc()

    interfaces = None

if OUTGOING_ROUTING == "auto":
    # Address detection failed: let iOS route connections
    OUTGOING_ROUTING = "system"
if OUTGOING_ROUTING == "system":
    CONNECT_HOST_IPV4 = None
    CONNECT_HOST_IPV6 = None

if LISTEN_HOST == "auto":
    if proxy_iface_kind:
        LISTEN_HOST = PROXY_HOST
    else:
        LISTEN_HOST = "0.0.0.0"
        initial_output += (
            "Listening on all interfaces, because no hotspot or WiFi address was found\n"
        )


def parse_tailnet_routes(routes):
    """IPv4 networks from TAILNET_ROUTES. IPv6 addresses already go to the proxy."""
    networks = []
    for route in routes:
        try:
            network = ipaddress.ip_network(route, strict=False)
        except ValueError as e:
            raise SystemExit("Invalid TAILNET_ROUTES entry %r: %s" % (route, e))
        if network.version == 4:
            networks.append(network)
    return networks


TAILNET_ROUTES = parse_tailnet_routes(TAILNET_ROUTES)

print(initial_output)


PAC_TEMPLATE = r"""
function FindProxyForURL(url, host)
{
   var proxy = %(proxy)s;
   // Tailscale MagicDNS suffixes and subnet routes (TAILNET_DNS_SUFFIXES, TAILNET_ROUTES)
   var tailnetSuffixes = %(suffixes)s;
   var tailnetRoutes = %(routes)s;

   host = host.toLowerCase();
   if (host.charAt(0) == "[") {
      host = host.substring(1, host.length - 1);
   }
   if (host.charAt(host.length - 1) == ".") {
      host = host.substring(0, host.length - 1);
   }
   if (host == "localhost") {
      return "DIRECT";
   }
   // Tailnet names: only the phone can resolve these
   for (var i = 0; i < tailnetSuffixes.length; i++) {
      if (host == tailnetSuffixes[i] || dnsDomainIs(host, "." + tailnetSuffixes[i])) {
         return proxy;
      }
   }
   if (%(plain)s && isPlainHostName(host)) {
      return proxy;
   }
   // IPv6 addresses, including tailnet ones (fd7a:115c:a1e0::/48), go through the phone
   if (host.indexOf(":") >= 0) {
      return proxy;
   }
   var ip = host;
   if (!/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/.test(host)) {
      ip = dnsResolve(host);
      if (!ip) {
         return proxy;
      }
   }
   // Subnet routes reached through Tailscale go through the phone, even private ones
   for (var j = 0; j < tailnetRoutes.length; j++) {
      if (isInNet(ip, tailnetRoutes[j][0], tailnetRoutes[j][1])) {
         return proxy;
      }
   }
   // Other private addresses are on the local network. Everything else, including
   // tailnet addresses (100.64.0.0/10), goes through the phone.
   if (isInNet(ip, "192.168.0.0", "255.255.0.0") ||
       isInNet(ip, "172.16.0.0", "255.240.0.0") ||
       isInNet(ip, "10.0.0.0", "255.0.0.0")) {
      return "DIRECT";
   }
   return proxy;
}
"""


def make_pac(phost, pport):
    import json

    suffixes = [s.strip(".").lower() for s in TAILNET_DNS_SUFFIXES if s.strip(".")]
    routes = [[str(net.network_address), str(net.netmask)] for net in TAILNET_ROUTES]
    return PAC_TEMPLATE.lstrip() % {
        "proxy": json.dumps("SOCKS5 %s:%d; SOCKS %s:%d" % (phost, pport, phost, pport)),
        "suffixes": json.dumps(suffixes),
        "routes": json.dumps(routes),
        "plain": "true" if PLAIN_HOSTNAMES_VIA_PHONE else "false",
    }


def create_wpad_server(hhost, hport, phost, pport):
    from http.server import BaseHTTPRequestHandler, HTTPServer

    pac = make_pac(phost, pport).encode()

    class HTTPHandler(BaseHTTPRequestHandler):
        def do_HEAD(s):
            s.send_response(200)
            s.send_header("Content-type", "application/x-ns-proxy-autoconfig")
            s.end_headers()

        def do_GET(s):
            s.send_response(200)
            s.send_header("Content-type", "application/x-ns-proxy-autoconfig")
            s.end_headers()
            s.wfile.write(pac)

    HTTPServer.allow_reuse_address = True
    server = HTTPServer((hhost, hport), HTTPHandler)
    return server


def run_wpad_server(server):
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    import asyncio

    wpad_server = create_wpad_server(LISTEN_HOST, WPAD_PORT, PROXY_HOST, SOCKS_PORT)

    initial_output += "PAC URL: http://{}:{}/wpad.dat\n".format(PROXY_HOST, WPAD_PORT)
    initial_output += "SOCKS Address: {}:{}\n".format(
        PROXY_HOST or LISTEN_HOST, SOCKS_PORT
    )
    initial_output += "HTTP Proxy Address: {}:{}\n".format(
        PROXY_HOST or LISTEN_HOST, HTTP_PORT
    )
    stats = StatusMonitor(initial_output)
    logging.getLogger().addHandler(stats)

    thread = threading.Thread(target=run_wpad_server, args=(wpad_server,))
    thread.daemon = True
    thread.start()

    async def main():
        server = AsyncProxyServer(
            AsyncSocks5Handler,
            listen_hosts=LISTEN_HOST,
            listen_port=SOCKS_PORT,
            traffic_stats=stats,
            resolver=resolver,
            connect_host_ipv4=CONNECT_HOST_IPV4,
            connect_host_ipv6=CONNECT_HOST_IPV6,
            system_dns_suffixes=TAILNET_DNS_SUFFIXES,
            plain_hostnames_via_system_dns=PLAIN_HOSTNAMES_VIA_PHONE,
        )
        asyncio.create_task(server.run())

        server = AsyncProxyServer(
            AsyncHTTPProxyHandler,
            listen_hosts=LISTEN_HOST,
            listen_port=HTTP_PORT,
            traffic_stats=stats,
            resolver=resolver,
            connect_host_ipv4=CONNECT_HOST_IPV4,
            connect_host_ipv6=CONNECT_HOST_IPV6,
            system_dns_suffixes=TAILNET_DNS_SUFFIXES,
            plain_hostnames_via_system_dns=PLAIN_HOSTNAMES_VIA_PHONE,
        )
        asyncio.create_task(server.run())

        await stats.render_forever()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("Shutting down.")
        wpad_server.shutdown()
