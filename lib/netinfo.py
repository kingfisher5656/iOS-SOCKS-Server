r"""Network interface detection, classification, and peer access control.

Improvements over static startup detection:
- Checks `IFF_UP` so stale/down interfaces are ignored.
- Falls back to parsing `ifconfig` output (proven in a-Shell via BariStore) if
  `getifaddrs` fails.
- Detects Personal Hotspot on `bridge*` AND USB tethering on `en*` (`172.20.10.0/24`).
- Detects Wi-Fi on any `en\d+` (including `en2` on some iPhones), preferring the
  active LAN route and non-link-local IPv4 (falling back to 169.254.x.x for ad-hoc).
- Identifies cellular interfaces explicitly (`pdp_ip*`) rather than accidentally
  picking AirDrop (`awdl0`), `llw0`, or `ap1`.
- Computes allowed local client subnets so `LISTEN_HOST = "auto"` can bind
  `0.0.0.0` safely (allowing Personal Hotspot clients to join BEFORE or AFTER
  startup and survive hotspot reconnects) while strictly rejecting Tailscale
  and external peers.
"""

import asyncio
import ipaddress
import logging
import re
import socket
import subprocess
from collections import defaultdict
from dataclasses import dataclass, field

from . import ifaddrs

logger = logging.getLogger("netinfo")

HOTSPOT_DEFAULT_HOST = "172.20.10.1"
HOTSPOT_IPV4_NET = ipaddress.ip_network("172.20.10.0/24")
LINK_LOCAL_IPV4_NET = ipaddress.ip_network("169.254.0.0/16")
LOOPBACK_IPV4_NET = ipaddress.ip_network("127.0.0.0/8")
LOOPBACK_IPV6_NET = ipaddress.ip_network("::1/128")
LINK_LOCAL_IPV6_NET = ipaddress.ip_network("fe80::/10")

# Tailscale assigns 100.64.0.0/10 (IPv4) and fd7a:115c:a1e0::/48 (IPv6).
# Other VPNs (e.g. Cloudflare WARP) also use 100.64.0.0/10, so only the IPv6
# prefix uniquely identifies Tailscale's utun interface.
TAILSCALE_IPV4 = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_IPV6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")

NON_ROUTABLE_IPV6 = tuple(
    ipaddress.ip_network(n)
    for n in (
        "ff00::/8",
        "fe80::/10",
        "fc00::/7",
        "::/8",
        "2001:db8::/32",
        "2001::/32",
        "2002::/16",
        "ff02::/16",
    )
)


def is_globally_routable_ipv6(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr.split("%")[0])
    except ValueError:
        return False
    if ip.version != 6:
        return False
    return not any(ip in net for net in NON_ROUTABLE_IPV6)


def iface_in(iface: ifaddrs.Interface, network: ipaddress._BaseNetwork) -> bool:
    if not iface.addr or iface.addr.family not in (socket.AF_INET, socket.AF_INET6):
        return False
    try:
        ip = ipaddress.ip_address(iface.addr.address.split("%")[0])
    except ValueError:
        return False
    return ip.version == network.version and ip in network


def _is_link_local_ipv4(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
        return ip.version == 4 and (ip in LINK_LOCAL_IPV4_NET or ip in LOOPBACK_IPV4_NET)
    except ValueError:
        return True


def _route_local_ipv4() -> str | None:
    """Return the source IPv4 the OS selects toward typical private LAN targets."""
    for target in ("192.168.1.1", "10.255.255.255", "172.16.0.1"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target, 9))
                addr = s.getsockname()[0]
            if addr and addr != "0.0.0.0" and not _is_link_local_ipv4(addr):
                return addr
        except OSError:
            pass
    return None


def _parse_ifconfig(text: str) -> list[ifaddrs.Interface]:
    """Fallback interface parser from `ifconfig` output (a-Shell compatible)."""
    interfaces: list[ifaddrs.Interface] = []
    cur_name: str | None = None
    cur_flags = 0

    for raw_line in text.splitlines():
        line = raw_line
        if line and not line[0].isspace():
            m = re.match(r"([\w.\-]+):\s*flags=([0-9a-fA-Fx]+)<([^>]*)>", line)
            if m:
                cur_name = m.group(1)
                flag_names = set(m.group(3).split(","))
                cur_flags = ifaddrs.IFF_UP if "UP" in flag_names else 0
                if "LOOPBACK" in flag_names:
                    cur_flags |= ifaddrs.IFF_LOOPBACK
                if "RUNNING" in flag_names:
                    cur_flags |= ifaddrs.IFF_RUNNING
            continue
        if not cur_name:
            continue
        words = line.split()
        if len(words) < 2:
            continue
        if words[0] == "inet":
            addr = words[1]
            mask_sa = None
            if "netmask" in words:
                idx = words.index("netmask")
                if idx + 1 < len(words):
                    mval = words[idx + 1]
                    try:
                        if mval.startswith("0x"):
                            mask_str = socket.inet_ntoa(int(mval, 16).to_bytes(4, "big"))
                        else:
                            mask_str = mval
                        mask_sa = ifaddrs.SocketAddress(socket.AF_INET, mask_str)
                    except (ValueError, OSError):
                        pass
            interfaces.append(
                ifaddrs.Interface(
                    cur_name,
                    cur_flags,
                    ifaddrs.SocketAddress(socket.AF_INET, addr),
                    mask_sa,
                    None,
                )
            )
        elif words[0] == "inet6":
            addr = words[1].split("%")[0]
            interfaces.append(
                ifaddrs.Interface(
                    cur_name,
                    cur_flags,
                    ifaddrs.SocketAddress(socket.AF_INET6, addr),
                    None,
                    None,
                )
            )
    return interfaces


def read_interfaces() -> list[ifaddrs.Interface]:
    """Read active (IFF_UP) IPv4/IPv6 interfaces via getifaddrs, falling back to ifconfig."""
    try:
        return ifaddrs.get_active_ip_interfaces()
    except Exception as e:
        logger.debug("getifaddrs failed (%s), falling back to ifconfig", e)
        try:
            out = subprocess.run(
                ["ifconfig"], capture_output=True, text=True, timeout=5
            ).stdout
            if out.strip():
                return [i for i in _parse_ifconfig(out) if i.addr and (i.flags & ifaddrs.IFF_UP)]
        except Exception as e2:
            logger.debug("ifconfig fallback failed: %s", e2)
        return []


@dataclass
class NetworkState:
    proxy_host: str = HOTSPOT_DEFAULT_HOST
    proxy_iface_kind: str | None = None          # "hotspot", "wifi", or None
    proxy_iface_name: str | None = None
    outgoing_routing: str = "system"             # effective: "system" or "pinned"
    routing_label: str = "auto -> system"
    use_system_dns: bool = True
    connect_host_ipv4: str | None = None
    connect_host_ipv6: str | None = None
    connect_iface_ipv4: str | None = None
    connect_iface_ipv6: str | None = None
    candidate_ipv6: str | None = None
    candidate_ipv6_iface: str | None = None
    ipv6_error: str | None = None
    tailscale_iface: str | None = None
    tailscale_addr: str | None = None
    vpn_iface: str | None = None
    vpn_addr: str | None = None
    allowed_networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    detection_error: str | None = None

    def peer_allowed(self, peer_ip: str, listen_host: str = "auto") -> bool:
        """Whether an incoming client from `peer_ip` should be accepted."""
        if listen_host != "auto":
            return True
        try:
            ip = ipaddress.ip_address(peer_ip.split("%")[0])
        except ValueError:
            return False
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        # Never accept connections arriving from Tailscale peers in "auto" mode.
        if (ip.version == 4 and ip in TAILSCALE_IPV4) or (ip.version == 6 and ip in TAILSCALE_IPV6):
            return False
        for net in self.allowed_networks:
            if ip.version == net.version and ip in net:
                return True
        return False

    def summary_lines(self) -> list[str]:
        lines: list[str] = []
        if self.proxy_iface_kind == "hotspot":
            lines.append(
                "Hotspot active (%s) at %s" % (self.proxy_iface_name, self.proxy_host)
            )
        elif self.proxy_iface_kind == "wifi":
            lines.append(
                "Wi-Fi active (%s) at %s" % (self.proxy_iface_name, self.proxy_host)
            )
        else:
            lines.append(
                "Waiting for Personal Hotspot or Wi-Fi (default %s)" % self.proxy_host
            )

        if self.outgoing_routing == "system":
            lines.append(
                "Outgoing routing: system (%s) — iOS routes each connection" % self.routing_label
            )
        else:
            lines.append(
                "Outgoing routing: pinned (%s)" % self.routing_label
            )

        if self.tailscale_iface:
            if self.outgoing_routing == "system":
                lines.append(
                    "Tailscale: ON (%s at %s) — tailnet reachable"
                    % (self.tailscale_iface, self.tailscale_addr)
                )
            else:
                lines.append(
                    "Tailscale: ON (%s at %s) — unreachable in pinned mode"
                    % (self.tailscale_iface, self.tailscale_addr)
                )
        elif self.outgoing_routing == "system":
            lines.append("Tailscale: not active (turn on anytime without restarting)")

        if self.outgoing_routing == "pinned":
            if self.connect_host_ipv4:
                lines.append(
                    "IPv4 upstream: %s (%s)" % (self.connect_iface_ipv4, self.connect_host_ipv4)
                )
            if self.connect_host_ipv6:
                lines.append(
                    "IPv6 upstream: %s (%s)" % (self.connect_iface_ipv6, self.connect_host_ipv6)
                )
            elif self.ipv6_error:
                lines.append("IPv6 upstream disabled: %s" % self.ipv6_error)

        return lines


def _iface_network(iface: ifaddrs.Interface) -> ipaddress.IPv4Network | None:
    if not iface.addr or iface.addr.family != socket.AF_INET:
        return None
    addr = iface.addr.address
    mask = iface.netmask.address if (iface.netmask and iface.netmask.family == socket.AF_INET) else "255.255.255.0"
    try:
        return ipaddress.ip_network("%s/%s" % (addr, mask), strict=False)
    except ValueError:
        return None


def detect_network(
    *,
    configured_routing: str = "auto",
    use_phone_vpn: bool = True,
    configured_use_system_dns: str | bool = "auto",
    fallback_proxy_host: str = HOTSPOT_DEFAULT_HOST,
    interfaces: list[ifaddrs.Interface] | None = None,
    ipv6_probe_cache: dict[str, tuple[bool, str | None]] | None = None,
) -> NetworkState:
    """Inspect active interfaces and derive proxy host, routing, DNS, and allowlist."""
    state = NetworkState(proxy_host=fallback_proxy_host)
    state.allowed_networks = [
        LOOPBACK_IPV4_NET,
        LOOPBACK_IPV6_NET,
        HOTSPOT_IPV4_NET,
        LINK_LOCAL_IPV4_NET,
        LINK_LOCAL_IPV6_NET,
    ]

    if interfaces is None:
        interfaces = read_interfaces()

    iftypes: dict[str, list[ifaddrs.Interface]] = defaultdict(list)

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
        name = iface.name
        if name.startswith("lo"):
            continue
        if name.startswith("bridge"):
            iftypes["bridge"].append(iface)
        elif re.fullmatch(r"en\d+", name):
            if iface.addr.family == socket.AF_INET and iface.addr.address == HOTSPOT_DEFAULT_HOST:
                # USB tethering on iOS exposes the hotspot gateway (172.20.10.1) on an en* interface;
                # joining another iPhone's hotspot as a Wi-Fi client receives 172.20.10.2+, not .1.
                iftypes["bridge"].append(iface)
            else:
                iftypes["en"].append(iface)
        elif name in tailscale_names:
            iftypes["tailscale"].append(iface)
        elif name.startswith(("utun", "ipsec")):
            iftypes["vpn"].append(iface)
        elif name.startswith("pdp_ip"):
            iftypes["cell"].append(iface)

    # Add exact LAN/hotspot subnets to the auto-mode allowlist
    for iface in iftypes["bridge"] + iftypes["en"]:
        net = _iface_network(iface)
        if net is not None and net not in state.allowed_networks:
            state.allowed_networks.append(net)

    # Detect hotspot interface first (bridge* or USB tether 172.20.10.x)
    hotspot_iface = next(
        (i for i in iftypes["bridge"] if i.addr.family == socket.AF_INET),
        None,
    )

    # Detect Wi-Fi interface only when Hotspot is not active; skip route lookup when unambiguous.
    wifi_iface = None
    if hotspot_iface is None:
        en_ipv4 = [i for i in iftypes["en"] if i.addr.family == socket.AF_INET]
        if en_ipv4:
            routable = [i for i in en_ipv4 if not _is_link_local_ipv4(i.addr.address)]
            if len(routable) == 1:
                wifi_iface = routable[0]
            elif len(routable) > 1:
                route_ip = _route_local_ipv4()
                wifi_iface = (
                    next((i for i in routable if i.addr.address == route_ip), None)
                    or next((i for i in routable if i.name == "en0"), None)
                    or routable[0]
                )
            else:
                wifi_iface = en_ipv4[0]

    if hotspot_iface:
        state.proxy_host = hotspot_iface.addr.address
        state.proxy_iface_kind = "hotspot"
        state.proxy_iface_name = hotspot_iface.name
    elif wifi_iface:
        state.proxy_host = wifi_iface.addr.address
        state.proxy_iface_kind = "wifi"
        state.proxy_iface_name = wifi_iface.name

    # Outgoing routing decision
    if configured_routing == "auto":
        effective = "pinned" if state.proxy_iface_kind == "wifi" else "system"
        state.outgoing_routing = effective
        state.routing_label = "auto -> " + effective
    else:
        state.outgoing_routing = configured_routing
        state.routing_label = configured_routing

    # Tailscale visibility
    ts_iface = next(
        (i for i in iftypes["tailscale"] if iface_in(i, TAILSCALE_IPV4)),
        None,
    ) or next(
        (i for i in iftypes["tailscale"] if iface_in(i, TAILSCALE_IPV6)),
        None,
    )
    if ts_iface:
        state.tailscale_iface = ts_iface.name
        state.tailscale_addr = ts_iface.addr.address

    # Non-Tailscale VPN visibility
    vpn_v4 = next(
        (
            i
            for i in iftypes["vpn"]
            if i.addr.family == socket.AF_INET and not _is_link_local_ipv4(i.addr.address)
        ),
        None,
    )
    if vpn_v4:
        state.vpn_iface = vpn_v4.name
        state.vpn_addr = vpn_v4.addr.address

    # Pinned-mode upstream source address selection
    pinned_is_vpn = False
    if state.outgoing_routing == "pinned":
        candidates = []
        if use_phone_vpn and iftypes["vpn"]:
            candidates.extend(iftypes["vpn"])
        candidates.extend(iftypes["cell"])

        iface_ipv4 = next(
            (
                i
                for i in candidates
                if i.addr.family == socket.AF_INET and not _is_link_local_ipv4(i.addr.address)
            ),
            None,
        )
        pinned_is_vpn = bool(iface_ipv4 and iface_ipv4.name.startswith(("utun", "ipsec")))

        if iface_ipv4:
            state.connect_host_ipv4 = iface_ipv4.addr.address
            state.connect_iface_ipv4 = iface_ipv4.name

            v6_same = [
                i
                for i in candidates
                if i.addr.family == socket.AF_INET6
                and i.addr.address
                and i.name == iface_ipv4.name
                and (True if pinned_is_vpn else is_globally_routable_ipv6(i.addr.address))
            ]
            iface_ipv6 = v6_same[-1] if v6_same else None
        else:
            iface_ipv6 = None

        if iface_ipv6 is None and not pinned_is_vpn:
            v6_any = [
                i
                for i in candidates
                if i.addr.family == socket.AF_INET6
                and i.addr.address
                and is_globally_routable_ipv6(i.addr.address)
            ]
            iface_ipv6 = v6_any[-1] if v6_any else None

        if iface_ipv6:
            addr6 = iface_ipv6.addr.address.split("%")[0]
            state.candidate_ipv6 = addr6
            state.candidate_ipv6_iface = iface_ipv6.name
            if ipv6_probe_cache is not None and addr6 in ipv6_probe_cache:
                ok, err = ipv6_probe_cache[addr6]
                if ok:
                    state.connect_host_ipv6 = addr6
                    state.connect_iface_ipv6 = iface_ipv6.name
                else:
                    state.ipv6_error = err

    # DNS mode: in "auto", use system DNS for system routing or VPN-pinned mode,
    # and use cellular-bound dnspython only when pinned directly to cellular.
    if configured_use_system_dns == "auto":
        if state.outgoing_routing == "pinned" and not pinned_is_vpn and (
            state.connect_host_ipv4 or state.connect_host_ipv6
        ):
            state.use_system_dns = False
        else:
            state.use_system_dns = True
    else:
        state.use_system_dns = bool(configured_use_system_dns)

    return state


async def probe_ipv6_connectivity(source_ipv6: str, timeout: float = 2.0) -> tuple[bool, str | None]:
    """Non-blocking IPv6 connectivity test bound to `source_ipv6`."""
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(
                "2606:4700:4700::1111",
                80,
                local_addr=(source_ipv6, 0),
                family=socket.AF_INET6,
            ),
            timeout=timeout,
        )
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        return True, None
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)
