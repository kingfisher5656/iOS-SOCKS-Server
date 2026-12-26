#!python3
# Socks5/HTTP Proxy server for a-Shell / a-Shell mini / Pythonista on iOS
# Originally by @nneonneo; statistics & IPv6 by @philrosenthal;
# Tailscale, a-Shell keepalive, auto-recovery & Web UI enhancements.

import asyncio
import ipaddress
import json
import logging
import os
import signal
import socket
import sys
import threading
import time
from typing import Any, Callable, Sequence

from lib import VERSION, ashell, awake, clashmi, netinfo, state, webui
from lib.http_proxy_server import AsyncHTTPProxyHandler
from lib.proxy_server import AsyncProxyServer
from lib.socks5_server import AsyncSocks5Handler
from lib.status import StatusMonitor

## Configuration (defaults when no saved settings.json exists)
"""
Typical modes of operation:
- Personal Hotspot (simplest, Tailscale works):
  Just run `socks5` anytime — before OR after connecting your devices to Personal Hotspot.
  OUTGOING_ROUTING = "auto" uses iOS system routing on Hotspot so Tailscale works too.
- Shared Wi-Fi / ad-hoc Wi-Fi fake-tethering:
  Connect phone and devices to the same Wi-Fi network. OUTGOING_ROUTING = "auto"
  automatically switches to "pinned" mode and routes outgoing traffic & DNS over cellular
  (or a full-tunnel phone VPN when USE_PHONE_VPN = True).
- Settings changed in the built-in a-Shell Web UI are saved in
  ~/Documents/.ios-socks/settings.json, so you never have to edit this file.
"""

# Fallback IP shown before Hotspot or Wi-Fi is detected
PROXY_HOST = "172.20.10.1"
# How outgoing connections choose a network: "auto", "system", or "pinned"
OUTGOING_ROUTING = "auto"
# Optional explicit bind override for pinned mode (auto-detected when None)
CONNECT_HOST_IPV4 = None
CONNECT_HOST_IPV6 = None
# Time out connections after being idle in both directions for this many seconds
IDLE_TIMEOUT = 1800
# "auto" binds 0.0.0.0 with a strict local-subnet/hotspot peer allowlist (safe from
# Tailscale & Internet peers, and works even if Hotspot starts AFTER this script).
# "0.0.0.0" allows all peers; an explicit IP binds only that interface.
LISTEN_HOST = "auto"
# Port numbers to listen on
SOCKS_PORT = 9876  # SOCKS5 server
HTTP_PORT = 9877   # HTTP Proxy server
WPAD_PORT = 8088   # WPAD proxy autodiscovery server

USE_PHONE_VPN = True
# "auto" uses system DNS in system/VPN mode, and cellular-bound dnspython in Wi-Fi->cellular pinned mode.
USE_SYSTEM_DNS: str | bool = "auto"
CUSTOM_RESOLVERS: list[str] = []

# Background silent audio keepalive (keeps a-Shell / a-Shell mini alive behind other apps & lock screen)
ENABLE_KEEPALIVE = True
# Automatically stop proxy listeners & background keepalive when Personal Hotspot turns off,
# and resume them automatically once Personal Hotspot is back on while a-Shell is in foreground.
AUTO_STOP_WITHOUT_HOTSPOT = True
# Seconds Personal Hotspot must stay absent before auto-stopping an active session (avoids brief blips)
HOTSPOT_LOSS_GRACE_SECONDS = 6.0

## Tailscale
# Names under these DNS suffixes are always resolved by the phone's own resolver (MagicDNS)
TAILNET_DNS_SUFFIXES = ["ts.net", "beta.tailscale.net"]
# Treat bare names such as "nas" as MagicDNS short names
PLAIN_HOSTNAMES_VIA_PHONE = True
# Tailscale subnet routes to send through the proxy in PAC, e.g. ["192.168.1.0/24"]
TAILNET_ROUTES: list[str] = []

## End of configuration

DEFAULT_RESOLVERS = [
    "1.0.0.1",
    "1.1.1.1",
    "8.8.8.8",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2001:4860:4860::8844",
]


def parse_tailnet_routes(routes: Sequence[str]) -> list[ipaddress.IPv4Network]:
    """Parse IPv4 networks from TAILNET_ROUTES. IPv6 addresses already go to the proxy."""
    networks: list[ipaddress.IPv4Network] = []
    for route in routes:
        cleaned = route.strip()
        if not cleaned:
            continue
        try:
            network = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as e:
            raise ValueError("Invalid TAILNET_ROUTES entry %r: %s" % (route, e)) from e
        if network.version == 4:
            networks.append(network)
    return networks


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


def make_pac(
    phost: str,
    pport: int,
    *,
    tailnet_dns_suffixes: Sequence[str] | None = None,
    tailnet_routes: Sequence[ipaddress.IPv4Network] | None = None,
    plain_hostnames_via_phone: bool | None = None,
    mode: str = "socks",
) -> str:
    suffix_src = TAILNET_DNS_SUFFIXES if tailnet_dns_suffixes is None else tailnet_dns_suffixes
    route_src = parse_tailnet_routes(TAILNET_ROUTES) if tailnet_routes is None else list(tailnet_routes)
    plain = PLAIN_HOSTNAMES_VIA_PHONE if plain_hostnames_via_phone is None else plain_hostnames_via_phone

    suffixes = [s.strip(".").lower() for s in suffix_src if s.strip(".")]
    routes = [[str(net.network_address), str(net.netmask)] for net in route_src]
    if mode == "http":
        proxy_value = "PROXY %s:%d" % (phost, pport)
    else:
        proxy_value = "SOCKS5 %s:%d; SOCKS %s:%d" % (phost, pport, phost, pport)
    return PAC_TEMPLATE.lstrip() % {
        "proxy": json.dumps(proxy_value),
        "suffixes": json.dumps(suffixes),
        "routes": json.dumps(routes),
        "plain": "true" if plain else "false",
    }


def _host_header_ip(host_header: str) -> str | None:
    """Extract a valid IPv4/IPv6 literal from an HTTP Host header, else None."""
    if not host_header:
        return None
    h = host_header.strip()
    if h.startswith("["):
        end = h.find("]")
        if end < 0:
            return None
        candidate = h[1:end]
    else:
        candidate = h.rsplit(":", 1)[0] if h.count(":") == 1 else h
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if ip.is_unspecified:
        return None
    return str(ip)


class WpadServer:
    """Multi-threaded WPAD/PAC server with dynamic host selection and peer filtering."""

    def __init__(
        self,
        bind_host: str,
        port: int,
        get_pac_params: Callable[[], dict[str, Any]],
        peer_filter: Callable[[str], bool] | None = None,
    ) -> None:
        self.bind_host = bind_host
        self.port = port
        self.get_pac_params = get_pac_params
        self.peer_filter = peer_filter
        self._server: webui.InterruptibleHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def _render_response(self, req: webui.HTTPRequest) -> tuple[bytes, str, list[tuple[str, str]]]:
        params = self.get_pac_params()
        req_ip = _host_header_ip(req.header("host"))
        phost = req_ip or params["proxy_host"]
        path_only = req.path.split("?", 1)[0].lower()
        accept = req.header("accept").lower()

        if path_only in ("/clash.yaml", "/clash.yml", "/clashmi.yaml"):
            text = clashmi.render_yaml(
                phost,
                params["socks_port"],
                tailnet_dns_suffixes=params["tailnet_dns_suffixes"],
                tailnet_routes=params["tailnet_routes"],
            )
            return (
                text.encode("utf-8"),
                "text/yaml; charset=utf-8",
                clashmi.response_headers(),
            )

        if path_only in ("/clash", "/clashmi", "/setup") or (
            path_only == "/" and "text/html" in accept
        ):
            page = clashmi.render_setup_page(
                phost,
                params["socks_port"],
                params["http_port"],
                self.port,
            )
            return page.encode("utf-8"), "text/html; charset=utf-8", []

        if path_only in ("/http.pac", "/proxy.pac"):
            text = make_pac(
                phost,
                params["http_port"],
                tailnet_dns_suffixes=params["tailnet_dns_suffixes"],
                tailnet_routes=params["tailnet_routes"],
                plain_hostnames_via_phone=params["plain_hostnames_via_phone"],
                mode="http",
            )
        else:
            text = make_pac(
                phost,
                params["socks_port"],
                tailnet_dns_suffixes=params["tailnet_dns_suffixes"],
                tailnet_routes=params["tailnet_routes"],
                plain_hostnames_via_phone=params["plain_hostnames_via_phone"],
                mode="socks",
            )
        return text.encode("utf-8"), "application/x-ns-proxy-autoconfig", []

    def _handle_request(
        self, req: webui.HTTPRequest
    ) -> tuple[int, bytes | str, str, list[tuple[str, str]]]:
        if req.method not in ("GET", "HEAD"):
            return 405, b"", "text/plain; charset=utf-8", []
        if self.peer_filter is not None:
            peer_ip = req.client_address[0] if req.client_address else ""
            if not peer_ip or not self.peer_filter(peer_ip):
                return 403, b"", "text/plain; charset=utf-8", []
        body, ctype, extra = self._render_response(req)
        hdrs = [("Cache-Control", "no-store")]
        hdrs.extend(extra)
        return 200, body, ctype, hdrs

    def start(self) -> None:
        with self._lock:
            srv = webui.InterruptibleHTTPServer(
                (self.bind_host, self.port),
                self._handle_request,
                timeout=15,
                max_body=1024,
                log_name="wpad",
            )
            self._server = srv
            self._thread = threading.Thread(
                target=srv.serve_forever,
                kwargs={"poll_interval": 0.5},
                daemon=True,
                name="wpad",
            )
            self._thread.start()

    def stop(self) -> None:
        with self._lock:
            srv = self._server
            self._server = None
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass

    def restart(self) -> None:
        self.stop()
        self.start()


def _probe_tcp_port(host: str, port: int, timeout: float = 1.0) -> bool:
    """Quick loopback/local TCP connect check to verify iOS hasn't reclaimed a listener."""
    probe_host = "127.0.0.1" if host in ("0.0.0.0", "", "::") else host
    try:
        ip_obj = ipaddress.ip_address(probe_host)
    except ValueError:
        ip_obj = None
    try:
        if ip_obj is not None:
            family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((probe_host, port))
                return True
        with socket.create_connection((probe_host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _module_default_settings() -> dict[str, Any]:
    """Build baseline settings from top-level constants in socks5.py."""
    return state.normalize_settings(
        {
            "outgoing_routing": OUTGOING_ROUTING,
            "use_phone_vpn": USE_PHONE_VPN,
            "use_system_dns": USE_SYSTEM_DNS,
            "keepalive": ENABLE_KEEPALIVE,
            "auto_stop_without_hotspot": AUTO_STOP_WITHOUT_HOTSPOT,
            "keep_screen_on": False,
            "listen_host": LISTEN_HOST,
            "socks_port": SOCKS_PORT,
            "http_port": HTTP_PORT,
            "wpad_port": WPAD_PORT,
            "idle_timeout": IDLE_TIMEOUT,
            "tailnet_dns_suffixes": list(TAILNET_DNS_SUFFIXES),
            "plain_hostnames_via_phone": PLAIN_HOSTNAMES_VIA_PHONE,
            "tailnet_routes": list(TAILNET_ROUTES),
            "custom_resolvers": list(CUSTOM_RESOLVERS),
        }
    )


def _load_effective_settings(args: Any) -> dict[str, Any]:
    """Merge module defaults -> saved settings.json (if present) -> CLI flags."""
    cfg = _module_default_settings()
    if os.path.isfile(state.path("settings.json")):
        cfg = state.load_settings()

    if args.routing:
        cfg["outgoing_routing"] = args.routing
    if args.listen:
        cfg["listen_host"] = args.listen
    if args.allow_all:
        cfg["listen_host"] = "0.0.0.0"
    if args.socks_port is not None:
        cfg["socks_port"] = args.socks_port
    if args.http_port is not None:
        cfg["http_port"] = args.http_port
    if args.wpad_port is not None:
        cfg["wpad_port"] = args.wpad_port
    if args.no_keepalive:
        cfg["keepalive"] = False
    if args.auto_stop_without_hotspot is not None:
        cfg["auto_stop_without_hotspot"] = args.auto_stop_without_hotspot
    if args.keep_screen_on:
        cfg["keep_screen_on"] = True
    return state.normalize_settings(cfg)


class ProxyApp:
    """Coordinates SOCKS5, HTTP, WPAD, KeepAlive, Web UI, and auto-recovery."""

    def __init__(
        self,
        settings: dict[str, Any],
        *,
        use_ui: bool = True,
        foreground_probe: Callable[[], bool | None] | None = None,
        hotspot_loss_grace: float = HOTSPOT_LOSS_GRACE_SECONDS,
        watchdog_interval: float = 2.0,
    ) -> None:
        self.settings = dict(settings)
        self.use_ui = use_ui
        self.keepalive = awake.KeepAlive()
        self.stats = StatusMonitor(self.render_banner, interval=1.0)
        self.net_state = netinfo.NetworkState(proxy_host=PROXY_HOST)
        self._ipv6_cache: dict[str, tuple[bool, str | None]] = {}
        self._ipv6_failed_at: dict[str, float] = {}
        self._tailnet_networks = parse_tailnet_routes(self.settings["tailnet_routes"])
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._recoveries = 0
        self._dns_warned = False
        self._foreground_probe = foreground_probe or awake.is_foreground
        self.hotspot_loss_grace = max(0.0, float(hotspot_loss_grace))
        self.watchdog_interval = max(0.05, float(watchdog_interval))
        self._paused_for_hotspot = False
        self._resuming = False
        self._waiting_for_foreground = False
        self._hotspot_lost_at: float | None = None
        self._last_resume_error: str | None = None
        self._last_routing_key: tuple[Any, ...] | None = None
        self._pause_lock: asyncio.Lock | None = None

        self.listen_bind = "0.0.0.0" if self.settings["listen_host"] == "auto" else self.settings["listen_host"]
        self._peer_filter = self._check_peer if self.settings["listen_host"] == "auto" else None

        self.socks_server = AsyncProxyServer(
            AsyncSocks5Handler,
            listen_hosts=self.listen_bind,
            listen_port=self.settings["socks_port"],
            traffic_stats=self.stats,
            idle_timeout=self.settings["idle_timeout"],
            peer_filter=self._peer_filter,
        )
        self.http_server = AsyncProxyServer(
            AsyncHTTPProxyHandler,
            listen_hosts=self.listen_bind,
            listen_port=self.settings["http_port"],
            traffic_stats=self.stats,
            idle_timeout=self.settings["idle_timeout"],
            peer_filter=self._peer_filter,
        )
        self.wpad_server = WpadServer(
            self.listen_bind,
            self.settings["wpad_port"],
            self._pac_params,
            peer_filter=self._peer_filter,
        )

        saved_run = state.load_running()
        ui_port = webui.pick_port(saved_run[0] if saved_run else None)
        ui_key = saved_run[1] if saved_run else os.urandom(16).hex()
        self.webui = webui.WebUI(
            ui_port,
            ui_key,
            self.api_state,
            self.handle_action,
            on_reopen=self._reopen_ui if self.use_ui and ashell.is_ashell() else None,
            on_wake=self._notify_watchdog,
            foreground_probe=self._foreground_probe,
        )

        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._wake_event: asyncio.Event | None = None

    def _check_peer(self, peer_ip: str) -> bool:
        with self._lock:
            ns = self.net_state
            lh = self.settings["listen_host"]
        return ns.peer_allowed(peer_ip, lh)

    def _pac_params(self) -> dict[str, Any]:
        with self._lock:
            return {
                "proxy_host": self.net_state.proxy_host,
                "socks_port": self.settings["socks_port"],
                "http_port": self.settings["http_port"],
                "tailnet_dns_suffixes": list(self.settings["tailnet_dns_suffixes"]),
                "tailnet_routes": list(self._tailnet_networks),
                "plain_hostnames_via_phone": self.settings["plain_hostnames_via_phone"],
            }

    def _build_resolver_servers(self, use_system_dns: bool) -> list[str] | None:
        if use_system_dns:
            return None
        try:
            import dns.asyncresolver  # noqa: F401
        except ImportError:
            if not self._dns_warned:
                self._dns_warned = True
                logging.getLogger("socks5").warning("dnspython unavailable; using system DNS")
            return None
        return self.settings["custom_resolvers"] or list(DEFAULT_RESOLVERS)

    def _record_ipv6_probe(self, addr6: str, ok: bool, err: str | None) -> None:
        with self._refresh_lock:
            self._ipv6_cache[addr6] = (ok, err)
            if not ok:
                self._ipv6_failed_at[addr6] = time.monotonic()
            else:
                self._ipv6_failed_at.pop(addr6, None)

    def _apply_routing(self, ns: netinfo.NetworkState | None = None) -> None:
        """Push detected routing & DNS configuration to active proxy servers if changed."""
        with self._refresh_lock:
            with self._lock:
                target_ns = self.net_state if ns is None else ns
                suffixes = list(self.settings["tailnet_dns_suffixes"])
                plain = self.settings["plain_hostnames_via_phone"]
                custom_resolvers = tuple(self.settings["custom_resolvers"])

            is_pinned = target_ns.outgoing_routing == "pinned"
            c4 = target_ns.connect_host_ipv4 if is_pinned else None
            c6 = target_ns.connect_host_ipv6 if is_pinned else None

            routing_key = (
                is_pinned,
                c4,
                c6,
                target_ns.use_system_dns,
                custom_resolvers,
                tuple(suffixes),
                plain,
            )
            if routing_key != self._last_routing_key:
                resolver_servers = self._build_resolver_servers(target_ns.use_system_dns)
                for srv in (self.socks_server, self.http_server):
                    srv.configure_routing(
                        connect_host_ipv4=c4,
                        connect_host_ipv6=c6,
                        resolver=resolver_servers,
                        system_dns_suffixes=suffixes,
                        plain_hostnames_via_system_dns=plain,
                        pinned_mode=is_pinned,
                    )
                self._last_routing_key = routing_key

    def refresh_network(self, *, apply_routing: bool = True) -> tuple[netinfo.NetworkState, str | None]:
        """Re-detect interfaces and optionally push updated routing/DNS to proxy servers.

        Pass `apply_routing=False` while paused so cellular-bound `dnspython` is
        not imported or constructed until proxy listeners actually start/resume.
        Returns (new_state, unprobed_ipv6_candidate).
        """
        with self._refresh_lock:
            with self._lock:
                cfg_routing = self.settings["outgoing_routing"]
                use_vpn = self.settings["use_phone_vpn"]
                cfg_dns = self.settings["use_system_dns"]
                suffixes = list(self.settings["tailnet_dns_suffixes"])
                plain = self.settings["plain_hostnames_via_phone"]
                custom_resolvers = tuple(self.settings["custom_resolvers"])

            # Expire negative IPv6 probe results after 60s so transient cellular hiccups self-heal.
            now_mono = time.monotonic()
            for addr6, failed_ts in list(self._ipv6_failed_at.items()):
                if now_mono - failed_ts >= 60.0:
                    self._ipv6_failed_at.pop(addr6, None)
                    self._ipv6_cache.pop(addr6, None)

            ns = netinfo.detect_network(
                configured_routing=cfg_routing,
                use_phone_vpn=use_vpn,
                configured_use_system_dns=cfg_dns,
                fallback_proxy_host=PROXY_HOST,
                ipv6_probe_cache=self._ipv6_cache,
            )

            # Honor explicit top-level CONNECT_HOST overrides if user edited socks5.py
            if ns.outgoing_routing == "pinned":
                if CONNECT_HOST_IPV4:
                    ns.connect_host_ipv4 = CONNECT_HOST_IPV4
                if CONNECT_HOST_IPV6:
                    ns.connect_host_ipv6 = CONNECT_HOST_IPV6

            if apply_routing:
                is_pinned = ns.outgoing_routing == "pinned"
                c4 = ns.connect_host_ipv4 if is_pinned else None
                c6 = ns.connect_host_ipv6 if is_pinned else None

                routing_key = (
                    is_pinned,
                    c4,
                    c6,
                    ns.use_system_dns,
                    custom_resolvers,
                    tuple(suffixes),
                    plain,
                )
                if routing_key != self._last_routing_key:
                    resolver_servers = self._build_resolver_servers(ns.use_system_dns)
                    for srv in (self.socks_server, self.http_server):
                        srv.configure_routing(
                            connect_host_ipv4=c4,
                            connect_host_ipv6=c6,
                            resolver=resolver_servers,
                            system_dns_suffixes=suffixes,
                            plain_hostnames_via_system_dns=plain,
                            pinned_mode=is_pinned,
                        )
                    self._last_routing_key = routing_key

            with self._lock:
                self.net_state = ns

            unprobed = None
            if ns.candidate_ipv6 and not CONNECT_HOST_IPV6 and ns.candidate_ipv6 not in self._ipv6_cache:
                unprobed = ns.candidate_ipv6
            return ns, unprobed

    def urls(self) -> dict[str, str]:
        with self._lock:
            host = self.net_state.proxy_host
            sp = self.settings["socks_port"]
            hp = self.settings["http_port"]
            wp = self.settings["wpad_port"]
        return {
            "pac": "http://%s:%d/wpad.dat" % (host, wp),
            "http_pac": "http://%s:%d/http.pac" % (host, wp),
            "socks": "%s:%d" % (host, sp),
            "http": "%s:%d" % (host, hp),
            "clash_page": clashmi.setup_url(host, wp),
            "clash_yaml": clashmi.profile_url(host, wp),
            "clash_install": clashmi.install_uri(host, wp),
            "shortcut": ashell.shortcut_url(),
            "dashboard": self.webui.url(),
        }

    def render_banner(self) -> str:
        with self._lock:
            ns = self.net_state
            rec = self._recoveries
            paused = self._paused_for_hotspot
            waiting_fg = self._waiting_for_foreground
            want_ka = self.settings["keepalive"]
            auto_stop = self.settings["auto_stop_without_hotspot"]
        ka = self.keepalive.status()
        u = self.urls()
        lines = [
            "iOS-SOCKS-Server v%s (%s)" % (VERSION, ashell.app_name()),
        ]
        if paused:
            if waiting_fg:
                lines.append("Proxy status: PAUSED (Hotspot on — open %s in foreground to resume)" % ashell.app_name())
            else:
                lines.append("Proxy status: PAUSED (waiting for Personal Hotspot)")
        if paused and want_ka:
            lines.append("Background keepalive: PAUSED (hotspot off)")
        elif ka["active"]:
            lines.append("Background keepalive: ACTIVE (silent audio)")
        elif ka["enabled"] and ka.get("starting"):
            lines.append("Background keepalive: STARTING (silent audio)")
        elif ka["enabled"]:
            lines.append("Background keepalive: unavailable (%s)" % (ka["error"] or "non-iOS"))
        else:
            lines.append("Background keepalive: OFF")
        if auto_stop:
            lines.append("Hotspot auto-stop: ON (pauses when Hotspot turns off; resumes in foreground)")
        lines.extend(ns.summary_lines())
        if self.settings["listen_host"] == "auto":
            lines.append("Access control: local hotspot / LAN clients only (Tailscale blocked)")
        else:
            lines.append("Listening on: %s" % self.listen_bind)
        if rec:
            lines.append("Socket recoveries: %d" % rec)
        lines.append("")
        lines.append("PAC URL:            %s" % u["pac"])
        lines.append("SOCKS Address:      %s" % u["socks"])
        lines.append("HTTP Proxy Address: %s" % u["http"])
        lines.append("Clash Mi Setup:     %s" % u["clash_page"])
        return "\n".join(lines) + "\n"

    def api_state(self) -> dict[str, Any]:
        with self._lock:
            ns = self.net_state
            cfg = dict(self.settings)
            rec = self._recoveries
            paused = self._paused_for_hotspot
            waiting_fg = self._waiting_for_foreground
            last_err = self._last_resume_error
        return {
            "version": VERSION,
            "app_name": ashell.app_name(),
            "shortcut_label": ashell.shortcut_app_label(),
            "proxy": {
                "paused": paused,
                "pause_reason": "hotspot_off" if paused else None,
                "waiting_for_foreground": waiting_fg,
                "last_error": last_err,
            },
            "keepalive": self.keepalive.status(),
            "network": {
                "proxy_host": ns.proxy_host,
                "kind": ns.proxy_iface_kind,
                "iface": ns.proxy_iface_name,
                "outgoing_routing": ns.outgoing_routing,
                "routing_label": ns.routing_label,
                "use_system_dns": ns.use_system_dns,
                "tailscale_iface": ns.tailscale_iface,
                "tailscale_addr": ns.tailscale_addr,
                "connect_host_ipv4": ns.connect_host_ipv4,
                "connect_host_ipv6": ns.connect_host_ipv6,
                "recoveries": rec,
            },
            "urls": self.urls(),
            "stats": self.stats.snapshot(),
            "settings": cfg,
        }

    def request_stop(self) -> None:
        loop = self._loop
        ev = self._stop_event
        if loop is not None and ev is not None:
            try:
                loop.call_soon_threadsafe(ev.set)
            except RuntimeError:
                pass

    def _notify_watchdog(self) -> None:
        loop = self._loop
        ev = self._wake_event
        if loop is not None and ev is not None:
            try:
                loop.call_soon_threadsafe(ev.set)
            except RuntimeError:
                pass

    def _reopen_ui(self) -> bool:
        ev = self._stop_event
        if ev is not None and ev.is_set():
            return False
        if ashell.show_page(self.webui.url()):
            self.webui.mark_ui_opened()
            return True
        return False

    # Keys that can be mutated live from the dashboard without clobbering active CLI/bind overrides.
    _LIVE_MUTABLE_KEYS = {
        "keepalive",
        "auto_stop_without_hotspot",
        "outgoing_routing",
        "use_phone_vpn",
        "use_system_dns",
        "plain_hostnames_via_phone",
        "tailnet_routes",
        "tailnet_dns_suffixes",
        "custom_resolvers",
    }

    def _check_foreground(self) -> bool:
        """Return True if app is foreground-active (or platform cannot detect foreground)."""
        try:
            fg = self._foreground_probe()
        except Exception:
            return False
        return True if fg is None else bool(fg)

    async def _start_proxy_servers(self) -> None:
        """Start SOCKS5, HTTP, and WPAD servers atomically; roll back on bind failure."""
        started_socks = False
        started_http = False
        try:
            await self.socks_server.start()
            started_socks = True
            await self.http_server.start()
            started_http = True
            await asyncio.to_thread(self.wpad_server.start)
        except BaseException:
            if started_http:
                await self.http_server.stop()
            if started_socks:
                await self.socks_server.stop()
            raise

    async def _stop_proxy_servers(self) -> None:
        await self.socks_server.stop()
        await self.http_server.stop()
        await asyncio.to_thread(self.wpad_server.stop)

    async def _pause_for_hotspot(self) -> None:
        """Stop proxy listeners and background keepalive while Personal Hotspot is off."""
        lock = self._pause_lock
        assert lock is not None
        async with lock:
            with self._lock:
                if self._paused_for_hotspot:
                    return
            await self._stop_proxy_servers()
            await asyncio.to_thread(self.keepalive.stop)
            awake.set_screen_idle_disabled(False)
            with self._lock:
                self._paused_for_hotspot = True
                self._waiting_for_foreground = False
                self._hotspot_lost_at = None
                self._last_resume_error = None
            logging.getLogger("socks5").info(
                "Personal Hotspot turned off; paused proxy and background keepalive"
            )

    async def _resume_from_hotspot(
        self, *, reason: str = "Personal Hotspot active in foreground"
    ) -> bool:
        """Restart proxy listeners and (if enabled) background keepalive."""
        lock = self._pause_lock
        assert lock is not None
        async with lock:
            with self._lock:
                if not self._paused_for_hotspot:
                    return True
                self._resuming = True
            try:
                try:
                    _, unprobed_v6 = self.refresh_network(apply_routing=True)
                    if unprobed_v6:
                        ok, err = await netinfo.probe_ipv6_connectivity(unprobed_v6, timeout=2.0)
                        self._record_ipv6_probe(unprobed_v6, ok, err)
                        self.refresh_network(apply_routing=True)
                    await self._start_proxy_servers()
                except OSError as e:
                    with self._lock:
                        self._last_resume_error = str(e)
                    logging.getLogger("socks5").error("Failed to resume proxy listeners: %s", e)
                    return False

                # Re-read latest keepalive/screen settings after awaiting server startup so
                # live dashboard toggles during resume are never lost.
                with self._lock:
                    want_ka = self.settings["keepalive"]
                    want_screen = self.settings["keep_screen_on"]
                if want_ka:
                    await asyncio.to_thread(self.keepalive.start)
                else:
                    await asyncio.to_thread(self.keepalive.stop)
                if want_screen or (
                    ashell.is_pythonista() and not self.keepalive.status()["active"]
                ):
                    awake.set_screen_idle_disabled(True)

                with self._lock:
                    self._paused_for_hotspot = False
                    self._waiting_for_foreground = False
                    self._hotspot_lost_at = None
                    self._last_resume_error = None
                self._apply_routing()
            finally:
                with self._lock:
                    self._resuming = False
            logging.getLogger("socks5").info(
                "%s; resumed proxy%s",
                reason,
                " and background keepalive" if want_ka else "",
            )
            return True

    async def _sync_runtime_state(self, *, immediate_pause: bool = False) -> tuple[bool, str | None]:
        """Reconcile pause/resume and keepalive state after a live settings update."""
        with self._lock:
            auto_stop = self.settings["auto_stop_without_hotspot"]
            paused = self._paused_for_hotspot
            hotspot_on = self.net_state.proxy_iface_kind == "hotspot"

        if not auto_stop:
            with self._lock:
                self._hotspot_lost_at = None
                self._waiting_for_foreground = False
            if paused:
                ok = await self._resume_from_hotspot(reason="Auto-stop without Hotspot disabled")
                if not ok:
                    with self._lock:
                        return False, self._last_resume_error
        elif paused:
            if hotspot_on:
                fg = await asyncio.to_thread(self._check_foreground)
                if fg:
                    ok = await self._resume_from_hotspot()
                    if not ok:
                        with self._lock:
                            return False, self._last_resume_error
                else:
                    with self._lock:
                        self._waiting_for_foreground = True
                    return True, None
            else:
                return True, None
        elif immediate_pause and not hotspot_on:
            await self._pause_for_hotspot()
            return True, None

        # Not paused (including after a concurrent or just-completed resume):
        # synchronize the latest routing and keepalive state cleanly under _pause_lock.
        lock = self._pause_lock
        assert lock is not None
        async with lock:
            with self._lock:
                if self._paused_for_hotspot:
                    return True, None
                want_ka = self.settings["keepalive"]
            self._apply_routing()
            if want_ka:
                await asyncio.to_thread(self.keepalive.start)
            else:
                await asyncio.to_thread(self.keepalive.stop)
        return True, None

    def apply_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        filtered = {k: v for k, v in patch.items() if k in self._LIVE_MUTABLE_KEYS}
        if not filtered:
            return {"ok": False, "message": "No editable settings provided"}
        if "tailnet_routes" in filtered:
            if not isinstance(filtered["tailnet_routes"], list):
                return {"ok": False, "message": "tailnet_routes must be a list"}
            try:
                parsed = parse_tailnet_routes(filtered["tailnet_routes"])
            except ValueError as e:
                return {"ok": False, "message": str(e)}
        else:
            parsed = None

        saved = state.save_settings(filtered)
        with self._lock:
            merged = dict(self.settings)
            for k in filtered:
                if k in saved:
                    merged[k] = saved[k]
            self.settings = merged
            if parsed is not None:
                self._tailnet_networks = parsed
            current = dict(self.settings)

        # Re-apply routing/DNS/suffixes immediately when active or resuming (skip only while fully paused)
        with self._lock:
            apply_now = (not self._paused_for_hotspot) or self._resuming
        self.refresh_network(apply_routing=apply_now)

        # Apply keepalive and auto-stop-without-hotspot transitions safely
        loop = self._loop
        if loop is not None and loop.is_running() and self._pause_lock is not None:
            immediate_pause = "auto_stop_without_hotspot" in filtered
            try:
                running_loop = asyncio.get_running_loop()
            except RuntimeError:
                running_loop = None
            if running_loop is loop:
                loop.create_task(self._sync_runtime_state(immediate_pause=immediate_pause))
            else:
                fut = asyncio.run_coroutine_threadsafe(
                    self._sync_runtime_state(immediate_pause=immediate_pause), loop
                )
                try:
                    ok, err = fut.result(timeout=6.0)
                    if not ok:
                        return {"ok": False, "message": "Settings saved, but could not resume proxy: %s" % err}
                except Exception as e:
                    logging.getLogger("socks5").warning("Settings sync timed out: %s", e)
        elif "keepalive" in filtered:
            with self._lock:
                paused = self._paused_for_hotspot
            if current["keepalive"] and not paused:
                self.keepalive.start()
            else:
                self.keepalive.stop()

        return {"ok": True, "message": "Settings updated"}

    def handle_action(self, payload: dict[str, Any]) -> dict[str, Any]:
        act = payload.get("action")
        if act == "copy":
            text = str(payload.get("text") or "")
            return {"ok": ashell.copy(text)}
        if act == "settings":
            patch = payload.get("settings")
            if not isinstance(patch, dict):
                return {"ok": False, "message": "Invalid settings"}
            return self.apply_settings(patch)
        if act == "open_shortcut":
            url = ashell.shortcut_url()
            opened = ashell.open_url(url)
            return {"ok": True, "opened": opened, "url": url}
        if act == "check_update":
            from lib import updater

            try:
                newer = updater.newer_available()
                if newer:
                    return {"ok": True, "newer": newer}
                return {"ok": True, "newer": None, "message": "Already up to date (v%s)" % VERSION}
            except Exception as e:
                return {"ok": False, "message": str(e)}
        if act == "update":
            from lib import updater

            try:
                ver = updater.download_and_replace()
                if ver is None:
                    return {"ok": True, "message": "Already up to date (v%s)" % VERSION}
                return {"ok": True, "message": "Updated to v%s — restart socks5 to apply." % ver}
            except Exception as e:
                return {"ok": False, "message": str(e)}
        if act == "quit":
            self.request_stop()
            return {"ok": True, "message": "Stopping proxy"}
        return {"ok": False, "message": "Unknown action"}

    async def _watchdog_loop(self, stop_event: asyncio.Event) -> None:
        """Monitors network changes, hotspot auto-stop/resume, and recovers listeners after suspension."""
        last_wall = time.time()
        last_probe = time.monotonic()
        misses = {"socks": 0, "http": 0, "wpad": 0}
        suspend_threshold = max(4.0, self.watchdog_interval * 2.0)
        wake_event = self._wake_event

        stop_wait = asyncio.create_task(stop_event.wait())
        wake_wait = asyncio.create_task(wake_event.wait()) if wake_event is not None else None
        try:
            while not stop_event.is_set():
                woke_early = False
                if wake_event is not None:
                    if wake_wait is None or wake_wait.done():
                        wake_wait = asyncio.create_task(wake_event.wait())
                    await asyncio.wait(
                        (stop_wait, wake_wait),
                        timeout=self.watchdog_interval,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if stop_event.is_set():
                        return
                    if wake_event.is_set():
                        wake_event.clear()
                        woke_early = True
                        wake_wait = None
                else:
                    await asyncio.wait(
                        (stop_wait,),
                        timeout=self.watchdog_interval,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if stop_event.is_set():
                        return

                now_wall = time.time()
                wall_gap = now_wall - last_wall
                suspended = wall_gap > suspend_threshold
                if suspended:
                    logging.getLogger("socks5").info(
                        "Detected iOS suspension (%.0fs); verifying listeners", wall_gap
                    )

                # Refresh interfaces; skip resolver construction & external IPv6 probes while paused.
                with self._lock:
                    paused_before = self._paused_for_hotspot
                ns, unprobed_v6 = self.refresh_network(apply_routing=not paused_before)

                # Auto-stop proxy & keepalive when Personal Hotspot turns off;
                # resume automatically once Hotspot is back on and a-Shell is in foreground.
                now_mono = time.monotonic()
                with self._lock:
                    auto_stop = self.settings["auto_stop_without_hotspot"]
                    paused = self._paused_for_hotspot
                hotspot_on = ns.proxy_iface_kind == "hotspot"

                just_resumed = False
                if not auto_stop:
                    with self._lock:
                        self._hotspot_lost_at = None
                        self._waiting_for_foreground = False
                    if paused:
                        if await self._resume_from_hotspot(reason="Auto-stop without Hotspot disabled"):
                            misses["socks"] = misses["http"] = misses["wpad"] = 0
                            just_resumed = True
                elif not paused:
                    if hotspot_on:
                        with self._lock:
                            self._hotspot_lost_at = None
                    else:
                        should_pause = False
                        with self._lock:
                            if self._hotspot_lost_at is None:
                                self._hotspot_lost_at = now_mono
                            if (now_mono - self._hotspot_lost_at) >= self.hotspot_loss_grace:
                                should_pause = True
                        if should_pause:
                            await self._pause_for_hotspot()
                            misses["socks"] = misses["http"] = misses["wpad"] = 0
                else:
                    if hotspot_on:
                        fg = await asyncio.to_thread(self._check_foreground)
                        if fg:
                            with self._lock:
                                self._waiting_for_foreground = False
                            if await self._resume_from_hotspot():
                                misses["socks"] = misses["http"] = misses["wpad"] = 0
                                just_resumed = True
                        else:
                            with self._lock:
                                self._waiting_for_foreground = True
                    else:
                        with self._lock:
                            self._waiting_for_foreground = False

                with self._lock:
                    paused_now = self._paused_for_hotspot

                if unprobed_v6 and not paused_now and not just_resumed:
                    ok, err = await netinfo.probe_ipv6_connectivity(unprobed_v6, timeout=2.0)
                    self._record_ipv6_probe(unprobed_v6, ok, err)
                    self.refresh_network(apply_routing=True)

                # Probe listeners immediately after suspension/wake, otherwise every 6 seconds
                now_mono = time.monotonic()
                if suspended or woke_early or (now_mono - last_probe) >= 6.0:
                    last_probe = now_mono
                    threshold = 1 if suspended else 2

                    if not paused_now and not just_resumed:
                        checks = [
                            ("socks", self.settings["socks_port"], self.socks_server.restart),
                            ("http", self.settings["http_port"], self.http_server.restart),
                        ]
                        for name, port, restart_coro in checks:
                            ok = await asyncio.to_thread(_probe_tcp_port, self.listen_bind, port, 1.0)
                            if ok:
                                misses[name] = 0
                            else:
                                misses[name] += 1
                                if misses[name] >= threshold:
                                    lock = self._pause_lock
                                    assert lock is not None
                                    async with lock:
                                        with self._lock:
                                            if self._paused_for_hotspot:
                                                misses[name] = 0
                                                continue
                                        try:
                                            await restart_coro()
                                            misses[name] = 0
                                            with self._lock:
                                                self._recoveries += 1
                                            logging.getLogger("socks5").info("Recovered %s listener on port %d", name, port)
                                        except OSError as e:
                                            logging.getLogger("socks5").error("Failed to recover %s listener: %s", name, e)

                        wpad_ok = await asyncio.to_thread(_probe_tcp_port, self.listen_bind, self.settings["wpad_port"], 1.0)
                        if wpad_ok:
                            misses["wpad"] = 0
                        else:
                            misses["wpad"] += 1
                            if misses["wpad"] >= threshold:
                                lock = self._pause_lock
                                assert lock is not None
                                async with lock:
                                    with self._lock:
                                        skip_wpad = self._paused_for_hotspot
                                    if skip_wpad:
                                        misses["wpad"] = 0
                                    else:
                                        try:
                                            await asyncio.to_thread(self.wpad_server.restart)
                                            misses["wpad"] = 0
                                            with self._lock:
                                                self._recoveries += 1
                                            logging.getLogger("socks5").info("Recovered WPAD listener")
                                        except OSError as e:
                                            logging.getLogger("socks5").error("Failed to recover WPAD listener: %s", e)

                last_wall = time.time()
        finally:
            for t in (stop_wait, wake_wait):
                if t is not None and not t.done():
                    t.cancel()
            pending = [t for t in (stop_wait, wake_wait) if t is not None]
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

    async def _stdin_command_loop(self, stop_event: asyncio.Event) -> None:
        """Interactive terminal commands while Web UI runs in a-Shell (event-driven, zero polling)."""
        loop = asyncio.get_running_loop()
        lines_q: asyncio.Queue[str | None] = asyncio.Queue()

        def _deliver(val: str | None) -> None:
            try:
                loop.call_soon_threadsafe(lines_q.put_nowait, val)
            except RuntimeError:
                pass

        def _reader() -> None:
            while not stop_event.is_set():
                try:
                    line = sys.stdin.readline()
                except (OSError, ValueError):
                    _deliver(None)
                    return
                if not line:
                    _deliver(None)
                    return
                _deliver(line)

        threading.Thread(target=_reader, daemon=True, name="stdin").start()
        stop_wait = asyncio.create_task(stop_event.wait())
        try:
            while not stop_event.is_set():
                get_task = asyncio.create_task(lines_q.get())
                done, _ = await asyncio.wait(
                    (stop_wait, get_task),
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if stop_wait in done:
                    if not get_task.done():
                        get_task.cancel()
                        await asyncio.gather(get_task, return_exceptions=True)
                    return
                item = get_task.result()
                if item is None:
                    # EOF (e.g. non-interactive Shortcut launch): keep running until stopped via UI or signal.
                    await stop_wait
                    return
                word = item.strip().lower()
                if not word:
                    # Ignore blank lines (Shortcuts' Execute Command can emit one).
                    continue
                if word in ("q", "quit", "exit", "stop"):
                    stop_event.set()
                    return
                if word == "ui":
                    if not self._reopen_ui():
                        print("Dashboard URL:", self.webui.url(), flush=True)
                elif word == "status":
                    self.webui.mark_ui_closed()
                    print(self.render_banner(), flush=True)
                elif word == "copy":
                    self.webui.mark_ui_closed()
                    pac = self.urls()["pac"]
                    if ashell.copy(pac):
                        print("Copied PAC URL:", pac, flush=True)
                    else:
                        print("PAC URL:", pac, flush=True)
                else:
                    print("Commands: ui, status, copy, quit", flush=True)
        finally:
            if not stop_wait.done():
                stop_wait.cancel()
                await asyncio.gather(stop_wait, return_exceptions=True)

    async def run(self) -> int:
        self._loop = asyncio.get_running_loop()
        self._pause_lock = asyncio.Lock()
        stop_event = asyncio.Event()
        self._stop_event = stop_event
        self._wake_event = asyncio.Event()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                self._loop.add_signal_handler(sig, stop_event.set)
            except (NotImplementedError, RuntimeError, ValueError):
                pass

        # Initial network detection; defer resolver construction & IPv6 probe if starting paused.
        ns, unprobed_v6 = self.refresh_network(apply_routing=False)
        start_paused = (
            self.settings["auto_stop_without_hotspot"]
            and ns.proxy_iface_kind != "hotspot"
        )

        if start_paused:
            with self._lock:
                self._paused_for_hotspot = True
                self._waiting_for_foreground = False
                self._hotspot_lost_at = None
        else:
            if unprobed_v6:
                ok, err = await netinfo.probe_ipv6_connectivity(unprobed_v6, timeout=2.0)
                self._record_ipv6_probe(unprobed_v6, ok, err)
                ns, _ = self.refresh_network(apply_routing=True)
            else:
                self._apply_routing(ns)
            # Bind all servers upfront so port errors fail fast with a clear message.
            try:
                await self.socks_server.start()
            except OSError as e:
                print(
                    "Error: could not bind SOCKS5 port %d on %s: %s\n"
                    "Tip: another proxy may be running (try `socks5 stop` or `--socks-port`)."
                    % (self.settings["socks_port"], self.listen_bind, e),
                    file=sys.stderr,
                )
                return 1

            try:
                await self.http_server.start()
            except OSError as e:
                await self.socks_server.stop()
                print(
                    "Error: could not bind HTTP proxy port %d on %s: %s"
                    % (self.settings["http_port"], self.listen_bind, e),
                    file=sys.stderr,
                )
                return 1

            try:
                self.wpad_server.start()
            except OSError as e:
                await self.socks_server.stop()
                await self.http_server.stop()
                print(
                    "Error: could not bind WPAD port %d on %s: %s"
                    % (self.settings["wpad_port"], self.listen_bind, e),
                    file=sys.stderr,
                )
                return 1

        try:
            self.webui.start()
            state.save_running(self.webui.port, self.webui.key)
        except OSError as e:
            logging.getLogger("webui").warning("Dashboard could not start: %s", e)

        # Start background keepalive non-blocking on launch so AVAudioSession / AVAudioEngine
        # IPC overlaps with opening a-Shell's Web UI instead of stalling launch by 0.4-1.5s.
        if not start_paused:
            if self.settings["keepalive"]:
                ka_wait = 1.5 if ashell.is_pythonista() else 0.0
                self.keepalive.start(wait_timeout=ka_wait)
            if self.settings["keep_screen_on"] or (
                ashell.is_pythonista() and not self.keepalive.status()["active"]
            ):
                awake.set_screen_idle_disabled(True)

        root_logger = logging.getLogger()
        root_logger.addHandler(self.stats)

        watchdog_task = asyncio.create_task(self._watchdog_loop(stop_event))

        ui_opened = False
        if self.use_ui and ashell.is_ashell():
            ui_opened = self._reopen_ui()

        try:
            if ui_opened:
                print(
                    self.render_banner()
                    + "\nDashboard opened in a-Shell browser.\n"
                    + "Type `ui` to reopen, `status`, `copy`, or `quit` to stop.",
                    flush=True,
                )
                await self._stdin_command_loop(stop_event)
            else:
                await self.stats.render_forever(stop_event=stop_event)
        finally:
            watchdog_task.cancel()
            try:
                await watchdog_task
            except asyncio.CancelledError:
                pass
            root_logger.removeHandler(self.stats)
            self.keepalive.stop()
            awake.set_screen_idle_disabled(False)
            await self.socks_server.stop()
            await self.http_server.stop()
            self.wpad_server.stop()
            self.webui.stop()
            state.clear_running()
        return 0


def _pid_alive(pid: int) -> bool:
    """Return True if `pid` appears alive on this host (or cannot be proven dead)."""
    if pid <= 0:
        return False
    if ashell.is_ashell():
        # In a-Shell / a-Shell mini, all tabs and Shortcuts share one iOS process;
        # a mismatched PID means iOS restarted or killed the previous a-Shell process.
        return pid == os.getpid()
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True


def _check_existing_instance(
    *, retry_window: float = 2.0, retry_delay: float = 0.15
) -> tuple[int, str, dict[str, Any]] | None:
    info = state.load_running_info()
    if not info:
        return None
    port, key, saved_pid = info
    # Avoid a 2.0s startup stall when `running` is left behind by a killed/restarted process.
    if saved_pid is not None and not _pid_alive(saved_pid):
        ping = webui.ask_running(port, key, "api/ping", timeout=0.15)
        if ping and ping.get("ok"):
            return port, key, ping
        return None
    deadline = time.monotonic() + max(0.0, float(retry_window))
    while True:
        ping = webui.ask_running(port, key, "api/ping", timeout=0.6)
        if ping and ping.get("ok"):
            return port, key, ping
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        time.sleep(min(retry_delay, remaining))


def _cmd_status() -> int:
    running = _check_existing_instance()
    if not running:
        print("SOCKS5 proxy is not running.")
        return 1
    port, key, _ = running
    st = webui.ask_running(port, key, "api/state?passive=1", timeout=2.0)
    if not st:
        print("SOCKS5 proxy is running on control port %d." % port)
        return 0
    proxy_st = st.get("proxy") or {}
    paused = bool(proxy_st.get("paused"))
    if paused and st.get("settings", {}).get("keepalive"):
        ka = "paused (hotspot off)"
    elif st["keepalive"]["active"]:
        ka = "active"
    elif st["keepalive"].get("starting") and st["keepalive"]["enabled"]:
        ka = "starting"
    elif not st["keepalive"]["enabled"]:
        ka = "off"
    else:
        ka = "unavailable"
    if paused:
        run_label = (
            "Paused (open %s to resume)" % st.get("app_name", "a-Shell")
            if proxy_st.get("waiting_for_foreground")
            else "Paused (waiting for Hotspot)"
        )
    else:
        run_label = "Running (%ds)" % st["stats"]["uptime_seconds"]
    print("iOS-SOCKS-Server v%s — %s" % (st["version"], run_label))
    print("Keepalive:  %s" % ka)
    print("Network:    %s (%s)" % (st["network"]["kind"] or "waiting", st["network"]["proxy_host"]))
    print("PAC URL:    %s" % st["urls"]["pac"])
    print("SOCKS5:     %s" % st["urls"]["socks"])
    print("HTTP Proxy: %s" % st["urls"]["http"])
    if st["urls"].get("clash_page"):
        print("Clash Mi:   %s" % st["urls"]["clash_page"])
    print("Traffic:    In %.2f Mbps | Out %.2f Mbps | Conns %d" % (
        st["stats"]["in_mbps"], st["stats"]["out_mbps"], st["stats"]["connections"]
    ))
    return 0


def _cmd_stop() -> int:
    running = _check_existing_instance()
    if not running:
        print("SOCKS5 proxy is not running.")
        return 0
    port, key, _ = running
    webui.ask_running(port, key, "api/action", {"action": "quit"}, timeout=2.0)
    for _ in range(15):
        time.sleep(0.2)
        if not webui.ask_running(port, key, "api/ping", timeout=0.5):
            print("SOCKS5 proxy stopped.")
            return 0
    print("Stop signal sent to SOCKS5 proxy.")
    return 0


def _cmd_update(force: bool = False) -> int:
    from lib import updater

    try:
        ver = updater.download_and_replace(lambda msg: print(msg, flush=True), force=force)
    except RuntimeError as e:
        print("Update failed: %s" % e, file=sys.stderr)
        return 1
    if ver is None:
        print("iOS-SOCKS-Server v%s is already up to date." % VERSION)
    else:
        print("Updated to v%s. Run `socks5` to start the new version." % ver)
    return 0


class _DefaultArgs:
    """Fast-path CLI arguments for bare `socks5` launch (avoids importing argparse)."""

    command = "start"
    version = False
    no_ui = False
    no_keepalive = False
    auto_stop_without_hotspot = None
    keep_screen_on = False
    routing = None
    listen = None
    allow_all = False
    socks_port = None
    http_port = None
    wpad_port = None
    force = False
    verbose = False


def build_arg_parser():
    import argparse

    p = argparse.ArgumentParser(
        prog="socks5",
        description="iOS-SOCKS-Server: SOCKS5/HTTP/WPAD tethering proxy for a-Shell & Pythonista.",
    )
    p.add_argument(
        "command",
        nargs="?",
        choices=("start", "status", "stop", "update"),
        default="start",
        help="Subcommand (default: start)",
    )
    p.add_argument("-V", "--version", action="store_true", help="Print version and exit")
    p.add_argument("--cli", "--no-ui", dest="no_ui", action="store_true", help="Run terminal dashboard without opening a-Shell browser")
    p.add_argument("--no-keepalive", action="store_true", help="Disable silent audio background keepalive")
    p.add_argument(
        "--hotspot-auto",
        "--auto-stop-without-hotspot",
        dest="auto_stop_without_hotspot",
        action="store_true",
        default=None,
        help="Auto-stop proxy & keepalive when Personal Hotspot turns off and resume in foreground (default: on)",
    )
    p.add_argument(
        "--no-hotspot-auto",
        "--no-auto-stop-without-hotspot",
        dest="auto_stop_without_hotspot",
        action="store_false",
        help="Keep proxy & keepalive running even when Personal Hotspot is off (e.g. shared Wi-Fi)",
    )
    p.add_argument("--keep-screen-on", action="store_true", help="Disable screen auto-lock where supported")
    p.add_argument("--routing", choices=("auto", "system", "pinned"), help="Override outgoing routing mode")
    p.add_argument("--listen", help='Listen host ("auto", "0.0.0.0", or IP)')
    p.add_argument("--allow-all", action="store_true", help="Allow connections from all interfaces (disables local peer allowlist)")
    p.add_argument("--socks-port", type=int, help="SOCKS5 port (default 9876)")
    p.add_argument("--http-port", type=int, help="HTTP proxy port (default 9877)")
    p.add_argument("--wpad-port", type=int, help="WPAD PAC server port (default 8088)")
    p.add_argument("--force", action="store_true", help="With `update`, reinstall even if version matches")
    p.add_argument("-v", "--verbose", action="store_true", help="Verbose logging")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    ashell.leave_group_folder()
    ashell.raise_nofile_limit()

    argv_list = list(sys.argv[1:] if argv is None else argv)
    if not argv_list:
        args: Any = _DefaultArgs()
    elif len(argv_list) == 1 and argv_list[0] in ("-V", "--version"):
        print("iOS-SOCKS-Server %s" % VERSION)
        return 0
    else:
        args = build_arg_parser().parse_args(argv_list)

    if args.version:
        print("iOS-SOCKS-Server %s" % VERSION)
        return 0

    logging.basicConfig(level=logging.INFO if args.verbose else logging.ERROR)

    if args.command == "status":
        return _cmd_status()
    if args.command == "stop":
        return _cmd_stop()
    if args.command == "update":
        return _cmd_update(force=args.force)

    # Single-instance guard: if already running, reopen UI or show status cleanly.
    running = _check_existing_instance()
    if running:
        port, key, _ = running
        url = "http://127.0.0.1:%d/%s/" % (port, key)
        print("SOCKS5 proxy is already running.")
        if not args.no_ui and ashell.is_ashell():
            ashell.show_page(url)
        else:
            _cmd_status()
        return 0

    settings = _load_effective_settings(args)
    app = ProxyApp(settings, use_ui=not args.no_ui)
    try:
        return asyncio.run(app.run())
    except KeyboardInterrupt:
        print("Shutting down.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
