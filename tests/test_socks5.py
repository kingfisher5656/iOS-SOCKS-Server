"""Comprehensive test suite for iOS-SOCKS-Server (a-Shell, keepalive, proxy core, Web UI, installer)."""

import asyncio
import ctypes
import io
import json
import os
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import socks5
from lib import BRANCH, VERSION, ashell, awake, clashmi, ifaddrs, netinfo, qr, state, status, updater, validate, webui
from lib.http_proxy_server import AsyncHTTPProxyHandler
from lib.proxy_server import AsyncProxyServer, CustomSourceAddressResolver, SplitAddressResolver
from lib.socks5_server import AsyncSocks5Handler, SOCKS_VERSION, Socks5AddressType, UdpForwarder


def _mk_iface(name: str, family: int, addr: str, mask: str | None = None, flags: int = ifaddrs.IFF_UP | ifaddrs.IFF_RUNNING):
    return ifaddrs.Interface(
        name,
        flags,
        ifaddrs.SocketAddress(family, addr),
        ifaddrs.SocketAddress(family, mask) if mask else None,
        None,
    )


class TestValidateAndState(unittest.TestCase):
    def test_validate_repo(self):
        validate.check(ROOT)
        # Compatibility placeholder kept so older updaters (pre-2.0.4-dev.3) pass validate.py
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "lib", "home.py")))

    def test_remove_tree_nested(self):
        base = tempfile.mkdtemp(prefix="iossocks_test_")
        try:
            nested = os.path.join(base, "a", "b", "c")
            os.makedirs(nested)
            with open(os.path.join(nested, "f.txt"), "w") as f:
                f.write("hi")
            os.symlink(os.path.join(nested, "f.txt"), os.path.join(base, "a", "link"))
            state.remove_tree(base)
            self.assertFalse(os.path.exists(base))
        finally:
            if os.path.exists(base):
                state.remove_tree(base)

    def test_settings_normalization_and_persistence(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_home_")
        old = os.environ.get("IOS_SOCKS_HOME")
        os.environ["IOS_SOCKS_HOME"] = tmp
        try:
            clean = state.normalize_settings(
                {
                    "outgoing_routing": "invalid",
                    "socks_port": 999999,
                    "http_port": 8123,
                    "keepalive": False,
                    "auto_stop_without_hotspot": False,
                    "tailnet_routes": [" 192.168.1.0/24 ", ""],
                }
            )
            self.assertEqual(clean["outgoing_routing"], "auto")
            self.assertEqual(clean["socks_port"], 9876)
            self.assertEqual(clean["http_port"], 8123)
            self.assertFalse(clean["keepalive"])
            self.assertFalse(clean["auto_stop_without_hotspot"])
            self.assertEqual(clean["tailnet_routes"], ["192.168.1.0/24"])

            # Default is True, and non-bool values fall back to default True
            self.assertTrue(state.normalize_settings({})["auto_stop_without_hotspot"])
            self.assertTrue(
                state.normalize_settings({"auto_stop_without_hotspot": "no"})["auto_stop_without_hotspot"]
            )

            saved = state.save_settings(
                {"keepalive": False, "auto_stop_without_hotspot": False, "outgoing_routing": "system"}
            )
            self.assertFalse(saved["keepalive"])
            self.assertFalse(saved["auto_stop_without_hotspot"])
            loaded = state.load_settings()
            self.assertEqual(loaded["outgoing_routing"], "system")
            self.assertFalse(loaded["keepalive"])
            self.assertFalse(loaded["auto_stop_without_hotspot"])
        finally:
            if old is None:
                os.environ.pop("IOS_SOCKS_HOME", None)
            else:
                os.environ["IOS_SOCKS_HOME"] = old
            state.remove_tree(tmp)


class TestShortcutAndDashboard(unittest.TestCase):
    def test_shortcut_url_matches_ashell_variant(self):
        old = os.environ.get("APPNAME")
        try:
            os.environ["APPNAME"] = "a-Shell-mini"
            self.assertEqual(ashell.shortcut_url(), ashell.SHORTCUT_URL_ASHELL_MINI)
            self.assertEqual(ashell.shortcut_app_label(), "a-Shell mini")

            os.environ["APPNAME"] = "a-Shell"
            self.assertEqual(ashell.shortcut_url(), ashell.SHORTCUT_URL_ASHELL)
            self.assertEqual(ashell.shortcut_app_label(), "a-Shell")
        finally:
            if old is None:
                os.environ.pop("APPNAME", None)
            else:
                os.environ["APPNAME"] = old

    def test_dashboard_decluttered_layout_and_defaults(self):
        html = webui.DASHBOARD_HTML
        # Home screen links to Connect Devices and Settings submenus; Live Traffic is on Home
        self.assertIn('id="view-home"', html)
        self.assertIn('id="view-connect"', html)
        self.assertIn('id="view-settings"', html)
        self.assertIn('href="#connect"', html)
        self.assertIn('href="#settings"', html)
        # Scan in Clash Mi is selected by default
        self.assertIn('id="qr-clash" class="on"', html)
        self.assertIn("let qrMode = 'clash';", html)
        # Add to Home Screen profile removed; iOS Shortcut link added
        self.assertNotIn("add_home", html)
        self.assertNotIn("mobileconfig", html)
        self.assertIn("open_shortcut", html)
        self.assertIn("iOS Shortcut", html)
        # Hidden page does not keep polling
        self.assertIn("if (stopped || polling || document.hidden) return;", html)


class TestKeepAlive(unittest.TestCase):
    def test_keepalive_recovery_and_rebuild(self):
        events = []

        class FakeSilence:
            instances = 0

            def __init__(self):
                FakeSilence.instances += 1
                self.id = FakeSilence.instances
                self.checks = 0
                events.append(("init", self.id))

            def check(self):
                self.checks += 1
                if self.id == 1 and self.checks == 1:
                    return True  # simulated brief interruption restart
                if self.id == 1 and self.checks == 2:
                    raise OSError("route changed")
                return False

            def close(self):
                events.append(("close", self.id))

        ka = awake.KeepAlive(silence_factory=FakeSilence, poll_interval=0.05)
        self.assertTrue(ka.start(wait_timeout=1.0))
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and FakeSilence.instances < 2:
            time.sleep(0.03)
        st = ka.status()
        self.assertGreaterEqual(FakeSilence.instances, 2)
        self.assertTrue(st["active"])
        self.assertGreaterEqual(st["restarts"], 2)
        ka.stop()
        self.assertFalse(ka.status()["active"])
        self.assertIn(("close", 1), events)
        self.assertIn(("close", 2), events)

    def test_keepalive_graceful_failure(self):
        def unavailable():
            raise awake.UnavailableError("no AVAudioSession")

        ka = awake.KeepAlive(silence_factory=unavailable, poll_interval=0.05)
        self.assertFalse(ka.start(wait_timeout=1.0))
        st = ka.status()
        self.assertFalse(st["active"])
        self.assertIn("no AVAudioSession", st["error"] or "")
        ka.stop()

    def test_keepalive_retries_after_transient_startup_error(self):
        attempts = []

        class FlakySilence:
            def __init__(self):
                attempts.append(1)
                if len(attempts) == 1:
                    raise OSError("temporary phone call interruption")

            def check(self):
                return False

            def close(self):
                pass

        ka = awake.KeepAlive(silence_factory=FlakySilence, poll_interval=0.05)
        self.assertFalse(ka.start(wait_timeout=1.0))
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and not ka.status()["active"]:
            time.sleep(0.03)
        self.assertTrue(ka.status()["active"])
        self.assertGreaterEqual(len(attempts), 2)
        ka.stop()

    def test_uikit_foreground_probe_states(self):
        # On macOS/Linux (non-iOS), UIKit is unavailable and is_foreground() returns None.
        self.assertIsNone(awake.is_foreground())

        probe = awake._UIKitAppState()
        probe._loaded = True
        probe._unavailable = True
        self.assertIsNone(probe.is_foreground())

        # Simulate iOS UIKit available with Active (0), Inactive (1), Background (2), and timeout (None)
        probe2 = awake._UIKitAppState()
        probe2._loaded = True
        probe2._unavailable = False
        probe2._app = 0x1234
        with mock.patch.object(probe2, "_on_main", return_value=(True, awake.UI_APPLICATION_STATE_ACTIVE)):
            self.assertIs(probe2.is_foreground(), True)
        with mock.patch.object(probe2, "_on_main", return_value=(True, awake.UI_APPLICATION_STATE_INACTIVE)):
            self.assertIs(probe2.is_foreground(), False)
        with mock.patch.object(probe2, "_on_main", return_value=(True, awake.UI_APPLICATION_STATE_BACKGROUND)):
            self.assertIs(probe2.is_foreground(), False)
        with mock.patch.object(probe2, "_on_main", return_value=(False, None)):
            self.assertIs(probe2.is_foreground(), False)

    def test_uikit_worker_thread_reused(self):
        probe = awake._UIKitAppState()
        probe._loaded = True
        probe._unavailable = False
        probe._lib = mock.MagicMock()
        probe._lib.objc_autoreleasePoolPush.return_value = 1
        probe._lib.objc_autoreleasePoolPop.return_value = None
        probe._lib.sel_registerName.return_value = 7
        probe._ns_invocation_cls = 0x2000

        def fake_call(restype, obj, selector, *args):
            if selector == "getReturnValue:":
                addr = args[0][1]
                ctypes.c_long.from_address(addr).value = 0
                return None
            return 0x3000

        probe._call = fake_call
        ok1, val1 = probe._on_main(0x1000, "applicationState", ctypes.c_long, timeout=1.0)
        worker1 = probe._worker
        ok2, val2 = probe._on_main(0x1000, "applicationState", ctypes.c_long, timeout=1.0)
        worker2 = probe._worker
        self.assertTrue(ok1)
        self.assertEqual(val1, 0)
        self.assertTrue(ok2)
        self.assertEqual(val2, 0)
        self.assertIsNotNone(worker1)
        self.assertIs(worker1, worker2)


class TestNetInfo(unittest.TestCase):
    def test_real_ifaddrs_runs(self):
        ifaces = ifaddrs.get_interfaces()
        self.assertIsInstance(ifaces, list)
        self.assertGreater(len(ifaces), 0)

    def test_hotspot_and_tailscale(self):
        ifaces = [
            _mk_iface("lo0", socket.AF_INET, "127.0.0.1", "255.0.0.0"),
            _mk_iface("bridge100", socket.AF_INET, "172.20.10.1", "255.255.255.240"),
            _mk_iface("pdp_ip0", socket.AF_INET, "10.99.0.5", "255.255.255.0"),
            _mk_iface("utun4", socket.AF_INET, "100.100.1.2", "255.192.0.0"),
            _mk_iface("utun4", socket.AF_INET6, "fd7a:115c:a1e0::1234"),
        ]
        ns = netinfo.detect_network(interfaces=ifaces)
        self.assertEqual(ns.proxy_iface_kind, "hotspot")
        self.assertEqual(ns.proxy_host, "172.20.10.1")
        self.assertEqual(ns.outgoing_routing, "system")
        self.assertTrue(ns.use_system_dns)
        self.assertEqual(ns.tailscale_iface, "utun4")
        self.assertEqual(ns.tailscale_addr, "100.100.1.2")

        # Peer allowlist: hotspot & loopback allowed; Tailscale & Internet blocked
        self.assertTrue(ns.peer_allowed("127.0.0.1", "auto"))
        self.assertTrue(ns.peer_allowed("172.20.10.2", "auto"))
        self.assertFalse(ns.peer_allowed("100.100.1.5", "auto"))
        self.assertFalse(ns.peer_allowed("fd7a:115c:a1e0::99", "auto"))
        self.assertFalse(ns.peer_allowed("8.8.8.8", "auto"))
        self.assertTrue(ns.peer_allowed("100.100.1.5", "0.0.0.0"))

    def test_usb_tethering_classified_as_hotspot(self):
        ifaces = [
            _mk_iface("en5", socket.AF_INET, "172.20.10.1", "255.255.255.240"),
            _mk_iface("pdp_ip0", socket.AF_INET, "10.50.0.1"),
        ]
        ns = netinfo.detect_network(interfaces=ifaces)
        self.assertEqual(ns.proxy_iface_kind, "hotspot")
        self.assertEqual(ns.outgoing_routing, "system")

    def test_joining_other_iphone_hotspot_not_classified_as_local_hotspot(self):
        ifaces = [
            _mk_iface("en0", socket.AF_INET, "172.20.10.2", "255.255.255.240"),
            _mk_iface("pdp_ip0", socket.AF_INET, "10.50.0.1"),
        ]
        ns = netinfo.detect_network(interfaces=ifaces)
        self.assertEqual(ns.proxy_iface_kind, "wifi")
        self.assertEqual(ns.proxy_host, "172.20.10.2")
        self.assertEqual(ns.outgoing_routing, "pinned")

    def test_shared_wifi_pins_to_cellular_not_awdl(self):
        ifaces = [
            _mk_iface("en2", socket.AF_INET, "192.168.42.10", "255.255.255.0"),
            _mk_iface("awdl0", socket.AF_INET, "169.254.9.9", "255.255.0.0"),
            _mk_iface("ap1", socket.AF_INET, "172.16.0.1", "255.255.255.0"),
            _mk_iface("pdp_ip0", socket.AF_INET, "10.200.1.5", "255.255.255.0"),
            _mk_iface("utun3", socket.AF_INET, "100.64.0.10"),
            _mk_iface("utun3", socket.AF_INET6, "fd7a:115c:a1e0::abcd"),
        ]
        ns = netinfo.detect_network(interfaces=ifaces)
        self.assertEqual(ns.proxy_iface_kind, "wifi")
        self.assertEqual(ns.proxy_iface_name, "en2")
        self.assertEqual(ns.proxy_host, "192.168.42.10")
        self.assertEqual(ns.outgoing_routing, "pinned")
        self.assertEqual(ns.connect_host_ipv4, "10.200.1.5")
        self.assertEqual(ns.connect_iface_ipv4, "pdp_ip0")
        self.assertFalse(ns.use_system_dns)
        self.assertTrue(ns.peer_allowed("192.168.42.99", "auto"))
        self.assertFalse(ns.peer_allowed("192.168.99.1", "auto"))

    def test_ifconfig_parser(self):
        sample = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 172.20.10.1 netmask 0xfffffff0 broadcast 172.20.10.15
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
\tinet 100.100.1.2 --> 100.100.1.2 netmask 0xffff0000
\tinet6 fd7a:115c:a1e0::1%utun4 prefixlen 48
"""
        parsed = netinfo._parse_ifconfig(sample)
        ns = netinfo.detect_network(interfaces=parsed)
        self.assertEqual(ns.proxy_host, "172.20.10.1")
        self.assertEqual(ns.tailscale_iface, "utun4")

    def test_netinfo_skips_route_probe_on_hotspot_and_single_wifi(self):
        with mock.patch.object(netinfo, "_route_local_ipv4", side_effect=AssertionError("should not probe route")):
            # 1) Hotspot active alongside multiple Wi-Fi interfaces
            ns1 = netinfo.detect_network(
                interfaces=[
                    _mk_iface("bridge100", socket.AF_INET, "172.20.10.1", "255.255.255.240"),
                    _mk_iface("en0", socket.AF_INET, "192.168.1.10", "255.255.255.0"),
                    _mk_iface("en2", socket.AF_INET, "192.168.2.10", "255.255.255.0"),
                ]
            )
            self.assertEqual(ns1.proxy_iface_kind, "hotspot")
            # 2) Single unambiguous Wi-Fi interface
            ns2 = netinfo.detect_network(
                interfaces=[
                    _mk_iface("en0", socket.AF_INET, "192.168.1.10", "255.255.255.0"),
                    _mk_iface("pdp_ip0", socket.AF_INET, "10.99.0.5", "255.255.255.0"),
                ]
            )
            self.assertEqual(ns2.proxy_iface_kind, "wifi")
            self.assertEqual(ns2.proxy_host, "192.168.1.10")


class TestAsyncProxies(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Start a local TCP echo server
        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                while True:
                    data = await reader.read(4096)
                    if not data:
                        break
                    writer.write(b"ECHO:" + data)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        self.echo_srv = await asyncio.start_server(echo, "127.0.0.1", 0)
        self.echo_port = self.echo_srv.sockets[0].getsockname()[1]

        # Start a tiny local HTTP origin server that records request method & headers
        self.last_http_req = b""

        async def http_origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                req = bytearray()
                while b"\r\n\r\n" not in req:
                    chunk = await reader.read(4096)
                    if not chunk:
                        break
                    req += chunk
                self.last_http_req = bytes(req)
                body = b"OK-PATCH"
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\nConnection: close\r\n\r\n"
                    + body
                )
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        self.http_origin_srv = await asyncio.start_server(http_origin, "127.0.0.1", 0)
        self.http_origin_port = self.http_origin_srv.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.echo_srv.close()
        await self.echo_srv.wait_closed()
        self.http_origin_srv.close()
        await self.http_origin_srv.wait_closed()

    async def test_socks5_connect_half_close_and_restart(self):
        srv = AsyncProxyServer(
            AsyncSocks5Handler,
            listen_hosts="127.0.0.1",
            listen_port=0,
            idle_timeout=5.0,
        )
        raw = await srv.start()
        port = raw.sockets[0].getsockname()[1]
        srv.listen_port = port
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            self.assertEqual(await reader.readexactly(2), b"\x05\x00")

            req = struct.pack("!BBBB4sH", 5, 1, 0, 1, socket.inet_aton("127.0.0.1"), self.echo_port)
            writer.write(req)
            await writer.drain()
            reply = await reader.readexactly(10)
            self.assertEqual(reply[:2], b"\x05\x00")

            writer.write(b"hello")
            writer.write_eof()
            await writer.drain()
            resp = await reader.read()
            self.assertEqual(resp, b"ECHO:hello")
            writer.close()
            await writer.wait_closed()

            # Test listener restart recovery
            await srv.restart()
            reader2, writer2 = await asyncio.open_connection("127.0.0.1", port)
            writer2.write(b"\x05\x01\x00")
            await writer2.drain()
            self.assertEqual(await reader2.readexactly(2), b"\x05\x00")
            writer2.close()
            await writer2.wait_closed()
        finally:
            await srv.stop()

    async def test_http_proxy_connect_patch_and_error_cleanup(self):
        srv = AsyncProxyServer(
            AsyncHTTPProxyHandler,
            listen_hosts="127.0.0.1",
            listen_port=0,
            idle_timeout=5.0,
        )
        raw = await srv.start()
        port = raw.sockets[0].getsockname()[1]
        try:
            # 1) HTTP PATCH forwarding & single Connection: close header
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(
                (
                    "PATCH http://127.0.0.1:%d/item HTTP/1.1\r\n"
                    "Host: 127.0.0.1:%d\r\n"
                    "Connection: keep-alive\r\n"
                    "Proxy-Connection: keep-alive\r\n"
                    "Content-Length: 0\r\n\r\n"
                    % (self.http_origin_port, self.http_origin_port)
                ).encode()
            )
            await w.drain()
            data = await asyncio.wait_for(r.read(), timeout=3.0)
            self.assertIn(b"OK-PATCH", data)
            self.assertEqual(self.last_http_req.lower().count(b"connection:"), 1)
            self.assertIn(b"Connection: close", self.last_http_req)
            self.assertNotIn(b"Proxy-Connection", self.last_http_req)
            w.close()
            await w.wait_closed()

            # 2) HTTP CONNECT tunnel
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % (self.echo_port, self.echo_port)).encode())
            await w.drain()
            head = await r.readuntil(b"\r\n\r\n")
            self.assertIn(b"200 Connection established", head)
            w.write(b"tunnel-data")
            w.write_eof()
            await w.drain()
            self.assertEqual(await r.read(), b"ECHO:tunnel-data")
            w.close()
            await w.wait_closed()

            # 3) Unsupported method returns 501 and closes connection cleanly
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"TRACE http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            await w.drain()
            err = await asyncio.wait_for(r.read(), timeout=3.0)
            self.assertIn(b"501", err)
            w.close()
            await w.wait_closed()
        finally:
            await srv.stop()

    async def test_peer_filter_blocks_non_local(self):
        srv = AsyncProxyServer(
            AsyncSocks5Handler,
            listen_hosts="127.0.0.1",
            listen_port=0,
            peer_filter=lambda ip: False,
        )
        raw = await srv.start()
        port = raw.sockets[0].getsockname()[1]
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"\x05\x01\x00")
            try:
                await w.drain()
                data = await asyncio.wait_for(r.read(), timeout=2.0)
                self.assertEqual(data, b"")
            except ConnectionResetError:
                pass
            w.close()
            try:
                await w.wait_closed()
            except OSError:
                pass
        finally:
            await srv.stop()

    async def test_idle_timeout_reaps_zombie_connection(self):
        # Upstream server that accepts and never sends anything
        async def silent_server(reader, writer):
            try:
                await asyncio.sleep(5)
            finally:
                writer.close()
                await writer.wait_closed()

        silent = await asyncio.start_server(silent_server, "127.0.0.1", 0)
        silent_port = silent.sockets[0].getsockname()[1]
        srv = AsyncProxyServer(
            AsyncSocks5Handler,
            listen_hosts="127.0.0.1",
            listen_port=0,
            idle_timeout=0.3,
        )
        raw = await srv.start()
        port = raw.sockets[0].getsockname()[1]
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"\x05\x01\x00")
            await w.drain()
            await r.readexactly(2)
            w.write(struct.pack("!BBBB4sH", 5, 1, 0, 1, socket.inet_aton("127.0.0.1"), silent_port))
            await w.drain()
            await r.readexactly(10)
            t0 = time.monotonic()
            eof = await asyncio.wait_for(r.read(), timeout=2.0)
            elapsed = time.monotonic() - t0
            self.assertEqual(eof, b"")
            self.assertGreaterEqual(elapsed, 0.2)
            self.assertLess(elapsed, 1.5)
            w.close()
            await w.wait_closed()
        finally:
            await srv.stop()
            silent.close()
            await silent.wait_closed()

    async def test_restart_and_stop_do_not_hang_with_active_client(self):
        srv = AsyncProxyServer(
            AsyncSocks5Handler,
            listen_hosts="127.0.0.1",
            listen_port=0,
            idle_timeout=30.0,
        )
        raw = await srv.start()
        port = raw.sockets[0].getsockname()[1]
        srv.listen_port = port
        r, w = await asyncio.open_connection("127.0.0.1", port)
        try:
            # Open a SOCKS5 UDP ASSOCIATE and leave it open
            w.write(b"\x05\x01\x00")
            await w.drain()
            self.assertEqual(await r.readexactly(2), b"\x05\x00")
            w.write(struct.pack("!BBBB4sH", 5, 3, 0, 1, socket.inet_aton("0.0.0.0"), 0))
            await w.drain()
            reply = await r.readexactly(10)
            self.assertEqual(reply[:2], b"\x05\x00")

            # Restart listener while client is STILL connected — must not hang
            await asyncio.wait_for(srv.restart(), timeout=2.0)

            # New client can connect to the rebound listener immediately
            r2, w2 = await asyncio.open_connection("127.0.0.1", port)
            w2.write(b"\x05\x01\x00")
            await w2.drain()
            self.assertEqual(await r2.readexactly(2), b"\x05\x00")
            w2.close()
            await w2.wait_closed()

            # Stop while client is STILL connected — must not hang
            await asyncio.wait_for(srv.stop(), timeout=2.0)
        finally:
            w.close()
            try:
                await w.wait_closed()
            except OSError:
                pass
            await srv.stop()

    async def test_pinned_mode_without_source_refuses_unbound_connect(self):
        srv = AsyncProxyServer(AsyncSocks5Handler, listen_hosts="127.0.0.1", listen_port=0)
        srv.configure_routing(
            connect_host_ipv4=None,
            connect_host_ipv6=None,
            pinned_mode=True,
        )
        with self.assertRaises(OSError):
            await srv.tcp_connect(Socks5AddressType.IPV4, ("127.0.0.1", self.echo_port))

        fwd = UdpForwarder("test", srv, "127.0.0.1")
        with self.assertRaises(OSError):
            await fwd.start()

    async def test_udp_unknown_sender_does_not_crash(self):
        srv = AsyncProxyServer(AsyncSocks5Handler, listen_hosts="127.0.0.1", listen_port=0)
        fwd = UdpForwarder("test", srv, "127.0.0.1")
        await fwd.start()
        try:
            # Previously threw TypeError: not all arguments converted during string formatting
            await fwd.on_server_datagram(fwd.server_conn_ipv4, b"stray", ("1.2.3.4", 5353))
        finally:
            fwd.close()

    async def test_udp_sync_fast_path_and_cached_reply_header(self):
        loop = asyncio.get_running_loop()
        received = asyncio.Event()
        got_payloads: list[bytes] = []

        class EchoUdp(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                self.transport.sendto(b"PONG:" + data, addr)

        class ClientUdp(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                got_payloads.append(data)
                received.set()

        echo_t, _ = await loop.create_datagram_endpoint(EchoUdp, local_addr=("127.0.0.1", 0))
        client_t, _ = await loop.create_datagram_endpoint(ClientUdp, local_addr=("127.0.0.1", 0))
        echo_port = echo_t.get_extra_info("sockname")[1]
        srv = AsyncProxyServer(AsyncSocks5Handler, listen_hosts="127.0.0.1", listen_port=0)
        fwd = UdpForwarder("test", srv, "127.0.0.1")
        await fwd.start()
        try:
            fwd_port = fwd.client_conn.get_extra_info("sockname")[1]
            pkt = (
                struct.pack("!HBB4sH", 0, 0, Socks5AddressType.IPV4, socket.inet_aton("127.0.0.1"), echo_port)
                + b"hello-udp"
            )
            client_t.sendto(pkt, ("127.0.0.1", fwd_port))
            await asyncio.wait_for(received.wait(), timeout=2.0)
            self.assertEqual(len(got_payloads), 1)
            self.assertTrue(got_payloads[0].endswith(b"PONG:hello-udp"))
            # Cached header stored alongside peer mapping
            entry = fwd.connections.get((fwd.server_conn_ipv4, ("127.0.0.1", echo_port)))
            self.assertIsNotNone(entry)
            self.assertEqual(entry[1][:4], b"\x00\x00\x00\x01")
        finally:
            fwd.close()
            echo_t.close()
            client_t.close()

    async def test_one_way_tcp_traffic_survives_past_idle_timeout(self):
        # Upstream sends periodic chunks while client never sends anything after request
        async def streamer(reader, writer):
            try:
                for i in range(5):
                    writer.write(b"chunk")
                    await writer.drain()
                    await asyncio.sleep(0.1)
            finally:
                writer.close()
                await writer.wait_closed()

        stream_srv = await asyncio.start_server(streamer, "127.0.0.1", 0)
        stream_port = stream_srv.sockets[0].getsockname()[1]
        srv = AsyncProxyServer(
            AsyncSocks5Handler,
            listen_hosts="127.0.0.1",
            listen_port=0,
            idle_timeout=0.25,
        )
        raw = await srv.start()
        port = raw.sockets[0].getsockname()[1]
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"\x05\x01\x00")
            await w.drain()
            await r.readexactly(2)
            w.write(struct.pack("!BBBB4sH", 5, 1, 0, 1, socket.inet_aton("127.0.0.1"), stream_port))
            await w.drain()
            await r.readexactly(10)
            data = await asyncio.wait_for(r.read(), timeout=3.0)
            self.assertEqual(data, b"chunk" * 5)
            w.close()
            await w.wait_closed()
        finally:
            await srv.stop()
            stream_srv.close()
            await stream_srv.wait_closed()

    async def test_stop_closes_upstream_connection(self):
        upstream_closed = asyncio.Event()

        async def hold_open(reader, writer):
            try:
                await reader.read()
            finally:
                upstream_closed.set()
                writer.close()
                await writer.wait_closed()

        up_srv = await asyncio.start_server(hold_open, "127.0.0.1", 0)
        up_port = up_srv.sockets[0].getsockname()[1]
        srv = AsyncProxyServer(AsyncSocks5Handler, listen_hosts="127.0.0.1", listen_port=0, idle_timeout=60.0)
        raw = await srv.start()
        port = raw.sockets[0].getsockname()[1]
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"\x05\x01\x00")
            await w.drain()
            await r.readexactly(2)
            w.write(struct.pack("!BBBB4sH", 5, 1, 0, 1, socket.inet_aton("127.0.0.1"), up_port))
            await w.drain()
            await r.readexactly(10)

            await asyncio.wait_for(srv.stop(), timeout=2.0)
            await asyncio.wait_for(upstream_closed.wait(), timeout=2.0)
            w.close()
            try:
                await w.wait_closed()
            except OSError:
                pass
        finally:
            await srv.stop()
            up_srv.close()
            await up_srv.wait_closed()

    async def test_dns_cache_and_inflight_deduplication(self):
        # 1) CustomSourceAddressResolver enables dnspython LRUCache
        custom = CustomSourceAddressResolver(["1.1.1.1"], "10.0.0.1", None)
        self.assertIsNotNone(custom.resolver.cache)

        # 2) Concurrent _resolve_domain calls share one in-flight lookup
        srv = AsyncProxyServer(AsyncSocks5Handler, listen_hosts="127.0.0.1", listen_port=0)
        calls = {"v4": 0}

        class CountingResolver:
            async def resolve_ipv4(self, domain):
                calls["v4"] += 1
                await asyncio.sleep(0.05)
                return ["93.184.216.34"]

            async def resolve_ipv6(self, domain):
                await asyncio.sleep(0.05)
                return []

        srv.resolver = CountingResolver()
        srv.connect_host_ipv4 = "10.0.0.1"
        srv.connect_host_ipv6 = None
        results = await asyncio.gather(
            *[srv.resolve_address(Socks5AddressType.DOMAIN, ("example.com", 443)) for _ in range(6)]
        )
        self.assertEqual(calls["v4"], 1)
        for res in results:
            self.assertEqual(res.ipv4, ("93.184.216.34", 443))


class TestWpadWebUIAndInstaller(unittest.TestCase):
    _opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def test_wpad_dynamic_host_and_http_pac(self):
        params = {
            "proxy_host": "172.20.10.1",
            "socks_port": 9876,
            "http_port": 9877,
            "tailnet_dns_suffixes": ["ts.net"],
            "tailnet_routes": socks5.parse_tailnet_routes(["192.168.50.0/24"]),
            "plain_hostnames_via_phone": True,
        }
        port = webui.pick_port()
        wpad = socks5.WpadServer("127.0.0.1", port, lambda: params, peer_filter=lambda ip: ip == "127.0.0.1")
        wpad.start()
        try:
            req = urllib.request.Request("http://127.0.0.1:%d/wpad.dat" % port, headers={"Host": "172.20.10.1:%d" % port})
            with self._opener.open(req, timeout=2) as resp:
                body = resp.read().decode()
            self.assertIn("SOCKS5 172.20.10.1:9876", body)
            self.assertIn("192.168.50.0", body)

            req2 = urllib.request.Request("http://127.0.0.1:%d/http.pac" % port, headers={"Host": "192.168.1.9:%d" % port})
            with self._opener.open(req2, timeout=2) as resp2:
                body2 = resp2.read().decode()
            self.assertIn("PROXY 192.168.1.9:9877", body2)

            # Clash Mi YAML profile & headers
            req3 = urllib.request.Request(
                "http://127.0.0.1:%d/clash.yaml" % port,
                headers={"Host": "172.20.10.1:%d" % port},
            )
            with self._opener.open(req3, timeout=2) as resp3:
                self.assertIn("text/yaml", resp3.headers.get("Content-Type", ""))
                self.assertEqual(resp3.headers.get("profile-title"), "iPhone-SOCKS5")
                self.assertIn('filename="iPhone-SOCKS5.yaml"', resp3.headers.get("Content-Disposition", ""))
                yaml_body = resp3.read().decode()
            self.assertIn('server: "172.20.10.1"', yaml_body)
            self.assertIn("port: 9876", yaml_body)
            self.assertIn("udp: true", yaml_body)
            self.assertIn("type: fallback", yaml_body)
            self.assertIn("loopback-address:\n    - 10.7.0.1", yaml_body)
            self.assertIn("IP-CIDR,172.20.10.1/32,DIRECT,no-resolve", yaml_body)
            self.assertIn("IP-CIDR,10.7.0.1/32,DIRECT,no-resolve", yaml_body)
            self.assertIn("IP-CIDR,192.168.50.0/24,Proxy,no-resolve", yaml_body)
            # Loopback bypass must precede Tailscale subnet routes, which must precede private LAN DIRECT rules
            self.assertLess(
                yaml_body.index("IP-CIDR,10.7.0.1/32,DIRECT,no-resolve"),
                yaml_body.index("IP-CIDR,192.168.50.0/24,Proxy,no-resolve"),
            )
            self.assertLess(
                yaml_body.index("IP-CIDR,192.168.50.0/24,Proxy,no-resolve"),
                yaml_body.index("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"),
            )

            # Clash Mi 1-click setup page
            req4 = urllib.request.Request(
                "http://127.0.0.1:%d/clash" % port,
                headers={"Host": "172.20.10.1:%d" % port},
            )
            with self._opener.open(req4, timeout=2) as resp4:
                self.assertIn("text/html", resp4.headers.get("Content-Type", ""))
                page_body = resp4.read().decode()
            expected_link = clashmi.install_uri("172.20.10.1", port)
            self.assertIn('href="%s"' % expected_link.replace("&", "&amp;"), page_body)
            self.assertIn("Add to Clash Mi (1-Click)", page_body)

            # Root "/" serves HTML to browsers and PAC to non-HTML clients
            req5 = urllib.request.Request(
                "http://127.0.0.1:%d/" % port,
                headers={"Host": "172.20.10.1:%d" % port, "Accept": "text/html,application/xhtml+xml"},
            )
            with self._opener.open(req5, timeout=2) as resp5:
                self.assertIn("text/html", resp5.headers.get("Content-Type", ""))
                self.assertIn("Add to Clash Mi", resp5.read().decode())

            req6 = urllib.request.Request(
                "http://127.0.0.1:%d/" % port,
                headers={"Host": "172.20.10.1:%d" % port, "Accept": "*/*"},
            )
            with self._opener.open(req6, timeout=2) as resp6:
                self.assertIn("proxy-autoconfig", resp6.headers.get("Content-Type", ""))
        finally:
            wpad.stop()

    def test_clashmi_uris_yaml_and_qr(self):
        self.assertEqual(clashmi.profile_url("172.20.10.1", 8088), "http://172.20.10.1:8088/clash.yaml")
        self.assertEqual(clashmi.setup_url("fd7a:115c:a1e0::1", 8088), "http://[fd7a:115c:a1e0::1]:8088/clash")
        deep = clashmi.install_uri("172.20.10.1", 8088)
        self.assertEqual(
            deep,
            "clashmi://install-config?url=http%3A%2F%2F172.20.10.1%3A8088%2Fclash.yaml"
            "&name=iPhone-SOCKS5&overwrite=false",
        )
        # IPv6 YAML rendering & sanitization
        y6 = clashmi.render_yaml(
            "[fd7a:115c:a1e0::1]",
            9876,
            tailnet_dns_suffixes=["ts.net", "bad,suffix\ninjected"],
            tailnet_routes=["10.0.0.0/8"],
        )
        self.assertIn('server: "fd7a:115c:a1e0::1"', y6)
        self.assertIn("IP-CIDR6,fd7a:115c:a1e0::1/128,DIRECT,no-resolve", y6)
        self.assertIn("IP-CIDR,10.7.0.1/32,DIRECT,no-resolve", y6)
        self.assertLess(
            y6.index("IP-CIDR,10.7.0.1/32,DIRECT,no-resolve"),
            y6.index("IP-CIDR,10.0.0.0/8,Proxy,no-resolve"),
        )
        self.assertIn("DOMAIN-SUFFIX,ts.net,Proxy", y6)
        self.assertNotIn("injected", y6)
        self.assertIn("direct-nameserver:\n    - system", y6)
        self.assertIn("proxy-server-nameserver:\n    - system", y6)
        self.assertIn('tcp://1.1.1.1#Proxy', y6)
        self.assertIn('tcp://8.8.8.8#Proxy', y6)
        self.assertIn("enhanced-mode: fake-ip", y6)
        self.assertIn("loopback-address:\n    - 10.7.0.1", y6)
        # Proxy select defaults to Auto fallback (proxy-first -> DIRECT)
        self.assertIn("  - name: Proxy\n    type: select\n    proxies:\n      - Auto\n      - iPhone-SOCKS5\n      - DIRECT", y6)
        self.assertIn("  - name: Auto\n    type: fallback\n    proxies:\n      - iPhone-SOCKS5\n      - DIRECT", y6)
        self.assertIn('url: "http://cp.cloudflare.com/generate_204"', y6)
        self.assertIn('expected-status: "204"', y6)
        self.assertIn("interval: 20", y6)
        self.assertIn("timeout: 1500", y6)
        self.assertIn("max-failed-times: 1", y6)
        self.assertIn("lazy: true", y6)
        self.assertIn("MATCH,Proxy", y6)
        # No duplicate 10.7.0.1/32 rule if proxy host itself is 10.7.0.1
        y_loop = clashmi.render_yaml("10.7.0.1", 9876)
        self.assertEqual(y_loop.count("IP-CIDR,10.7.0.1/32,DIRECT,no-resolve"), 1)

        # QR format bits & SVG output for Clash Mi URLs
        for text in (
            clashmi.setup_url("172.20.10.1", 8088),
            clashmi.profile_url("172.20.10.1", 8088),
        ):
            g = qr.make_matrix(text)
            n = len(g)
            first = g[8][:6] + g[8][7:9] + [g[r][8] for r in (7, 5, 4, 3, 2, 1, 0)]
            second = [g[n - 1 - i][8] for i in range(7)] + g[8][-8:]
            self.assertEqual(first, second)
        svg = qr.to_svg(clashmi.setup_url("172.20.10.1", 8088))
        self.assertTrue(svg.startswith("<svg "))
        self.assertIn("</svg>", svg)
        self.assertIn("<path ", svg)

    def test_github_pages_clashmi_fallback_in_sync(self):
        docs_dir = os.path.join(ROOT, "docs")
        self.assertTrue(os.path.isfile(os.path.join(docs_dir, ".nojekyll")))
        self.assertTrue(os.path.isfile(os.path.join(docs_dir, "index.html")))

        yaml_path = os.path.join(docs_dir, "clash.yaml")
        with open(yaml_path, "r", encoding="utf-8") as f:
            static_yaml = f.read()
        self.assertEqual(static_yaml, clashmi.render_yaml("172.20.10.1", 9876))

        pages_base = "https://kingfisher5656.github.io/iOS-SOCKS-Server"
        expected_yaml_url = pages_base + "/clash.yaml"
        expected_deep = clashmi.install_uri_for_url(expected_yaml_url)

        html_path = os.path.join(docs_dir, "clash.html")
        with open(html_path, "r", encoding="utf-8") as f:
            page_html = f.read()
        self.assertIn('href="%s"' % expected_deep.replace("&", "&amp;"), page_html)
        self.assertIn(expected_yaml_url, page_html)
        self.assertIn('href="./clash.yaml"', page_html)
        self.assertIn("new URLSearchParams(location.search).get('branch')", page_html)
        self.assertIn(
            "https://raw.githubusercontent.com/kingfisher5656/iOS-SOCKS-Server/refs/heads/",
            page_html,
        )
        self.assertIn("'socks5-gui-dev': 'iPhone-SOCKS5-dev'", page_html)

        with open(os.path.join(ROOT, "README.md"), "r", encoding="utf-8") as f:
            readme = f.read()
        expected_page_url = (
            pages_base + "/clash.html"
            if BRANCH == "socks5-gui"
            else pages_base + "/clash.html?branch=" + BRANCH
        )
        self.assertIn(expected_page_url, readme)

    def test_webui_security_and_actions(self):
        port = webui.pick_port()
        key = os.urandom(16).hex()
        seen_actions = []

        def on_action(payload):
            seen_actions.append(payload)
            if payload.get("action") == "open_shortcut":
                return {"ok": True, "url": ashell.shortcut_url(), "opened": False}
            return {"ok": True}

        ui = webui.WebUI(
            port,
            key,
            lambda: {
                "version": VERSION,
                "ok": True,
                "urls": {
                    "clash_page": "http://172.20.10.1:8088/clash",
                    "clash_yaml": "http://172.20.10.1:8088/clash.yaml",
                },
            },
            on_action,
        )
        ui.start()
        try:
            self.assertTrue(ui.answers())
            ping = webui.ask_running(port, key, "api/ping")
            self.assertTrue(ping["ok"])

            # Wrong key -> 404
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self._opener.open("http://127.0.0.1:%d/%s/api/ping" % (port, "0" * 32), timeout=2)
            self.assertEqual(ctx.exception.code, 404)
            ctx.exception.close()

            # DNS rebinding Host -> 403
            bad_req = urllib.request.Request(
                "http://127.0.0.1:%d/%s/api/ping" % (port, key),
                headers={"Host": "evil.example:%d" % port},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                self._opener.open(bad_req, timeout=2)
            self.assertEqual(ctx2.exception.code, 403)
            ctx2.exception.close()

            # iOS Shortcut action
            res = webui.ask_running(port, key, "api/action", {"action": "open_shortcut"})
            self.assertTrue(res["ok"])
            self.assertEqual(res["url"], ashell.shortcut_url())

            # Clash Mi SVG QR endpoints (default is clash, explicit page & clash both work)
            for query in ("", "?kind=page", "?kind=clash"):
                with self._opener.open("http://127.0.0.1:%d/%s/api/qr%s" % (port, key, query), timeout=2) as qr_resp:
                    self.assertIn("image/svg+xml", qr_resp.headers.get("Content-Type", ""))
                    self.assertIn("<svg ", qr_resp.read().decode())

            # Interruptible shutdown completes well under 0.25s (socketpair wakeup)
            t0 = time.monotonic()
            ui.stop()
            self.assertLess(time.monotonic() - t0, 0.3)
        finally:
            ui.stop()

    def test_apply_settings_preserves_cli_overrides(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_ov_")
        old = os.environ.get("IOS_SOCKS_HOME")
        os.environ["IOS_SOCKS_HOME"] = tmp
        try:
            cfg = state.normalize_settings(
                {
                    "socks_port": 19080,
                    "http_port": 19081,
                    "wpad_port": 19082,
                    "outgoing_routing": "system",
                    "keepalive": True,
                }
            )
            app = socks5.ProxyApp(cfg, use_ui=False)
            res = app.apply_settings({"keepalive": False})
            self.assertTrue(res["ok"])
            self.assertEqual(app.settings["socks_port"], 19080)
            self.assertEqual(app.settings["outgoing_routing"], "system")
            self.assertFalse(app.settings["keepalive"])
            self.assertTrue(app.urls()["socks"].endswith(":19080"))
            self.assertEqual(app._pac_params()["socks_port"], 19080)
            app.keepalive.stop()
        finally:
            if old is None:
                os.environ.pop("IOS_SOCKS_HOME", None)
            else:
                os.environ["IOS_SOCKS_HOME"] = old
            state.remove_tree(tmp)

    def test_install_sh_end_to_end(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_inst_")
        try:
            tar_path = os.path.join(tmp, "repo.tar.gz")
            with tarfile.open(tar_path, "w:gz") as tf:
                for rel in ("socks5.py", "README.md", "install.sh", "lib", "dns"):
                    full = os.path.join(ROOT, rel)
                    if os.path.exists(full):
                        tf.add(full, arcname="iOS-SOCKS-Server-test/" + rel)

            inst_home = os.path.join(tmp, "home")
            inst_bin = os.path.join(tmp, "bin")
            env = dict(os.environ)
            env["IOS_SOCKS_HOME"] = inst_home
            env["SOCKS5_BIN_DIR"] = inst_bin
            env["SOCKS5_TARBALL"] = "file://" + tar_path

            with open(os.path.join(ROOT, "install.sh"), "rb") as f:
                script = f.read()
            proc = subprocess.run(
                ["sh"],
                input=script,
                capture_output=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode() + proc.stdout.decode())
            cmd = os.path.join(inst_bin, "socks5")
            self.assertTrue(os.path.isfile(cmd))
            out = subprocess.run([cmd, "--version"], capture_output=True, text=True, env=env, timeout=10)
            self.assertEqual(out.returncode, 0)
            self.assertIn(VERSION, out.stdout)
        finally:
            state.remove_tree(tmp)


class TestHotspotAutoStop(unittest.IsolatedAsyncioTestCase):
    async def _wait_until(self, predicate, timeout: float = 4.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            await asyncio.sleep(0.03)
        self.fail("Condition not met within %.1fs" % timeout)

    def _make_fake_keepalive(self):
        class _DummySilence:
            def check(self):
                return False

            def close(self):
                pass

        return awake.KeepAlive(silence_factory=_DummySilence, poll_interval=0.05)

    def _free_ports(self, n: int) -> list[int]:
        ports: list[int] = []
        sockets_kept: list[socket.socket] = []
        try:
            for _ in range(n):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.bind(("127.0.0.1", 0))
                ports.append(s.getsockname()[1])
                sockets_kept.append(s)
        finally:
            for s in sockets_kept:
                s.close()
        return ports

    async def test_hotspot_off_stops_and_resumes_only_in_foreground(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_hs_")
        old_home = os.environ.get("IOS_SOCKS_HOME")
        os.environ["IOS_SOCKS_HOME"] = tmp

        hotspot_ifaces = [
            _mk_iface("lo0", socket.AF_INET, "127.0.0.1", "255.0.0.0"),
            _mk_iface("bridge100", socket.AF_INET, "172.20.10.1", "255.255.255.240"),
            _mk_iface("pdp_ip0", socket.AF_INET, "10.99.0.5", "255.255.255.0"),
        ]
        no_hotspot_ifaces = [
            _mk_iface("lo0", socket.AF_INET, "127.0.0.1", "255.0.0.0"),
            _mk_iface("pdp_ip0", socket.AF_INET, "10.99.0.5", "255.255.255.0"),
        ]
        current_ifaces = {"list": hotspot_ifaces}
        fg_state = {"value": True}

        sp, hp, wp = self._free_ports(3)
        cfg = state.normalize_settings(
            {
                "listen_host": "127.0.0.1",
                "socks_port": sp,
                "http_port": hp,
                "wpad_port": wp,
                "keepalive": True,
                "auto_stop_without_hotspot": True,
            }
        )

        with mock.patch.object(netinfo, "read_interfaces", side_effect=lambda: list(current_ifaces["list"])):
            app = socks5.ProxyApp(
                cfg,
                use_ui=False,
                foreground_probe=lambda: fg_state["value"],
                hotspot_loss_grace=0.25,
                watchdog_interval=0.06,
            )
            app.keepalive = self._make_fake_keepalive()
            app.stats.render_forever = lambda stop_event=None: stop_event.wait()

            run_task = asyncio.create_task(app.run())
            try:
                # 1) Starts active while Hotspot is ON (keepalive activates asynchronously)
                await self._wait_until(lambda: socks5._probe_tcp_port("127.0.0.1", sp, 0.2))
                self.assertTrue(socks5._probe_tcp_port("127.0.0.1", hp, 0.2))
                self.assertTrue(socks5._probe_tcp_port("127.0.0.1", wp, 0.2))
                await self._wait_until(lambda: app.keepalive.status()["active"])
                self.assertFalse(app.api_state()["proxy"]["paused"])

                # 2) Brief drop (< grace) does NOT pause
                current_ifaces["list"] = no_hotspot_ifaces
                await asyncio.sleep(0.1)
                current_ifaces["list"] = hotspot_ifaces
                await asyncio.sleep(0.15)
                self.assertFalse(app.api_state()["proxy"]["paused"])
                self.assertTrue(app.keepalive.status()["active"])

                # 3) Sustained Hotspot OFF (in background) -> stops proxy & keepalive, WebUI stays up
                fg_state["value"] = False
                current_ifaces["list"] = no_hotspot_ifaces
                await self._wait_until(lambda: app.api_state()["proxy"]["paused"])
                self.assertFalse(socks5._probe_tcp_port("127.0.0.1", sp, 0.2))
                self.assertFalse(socks5._probe_tcp_port("127.0.0.1", hp, 0.2))
                self.assertFalse(socks5._probe_tcp_port("127.0.0.1", wp, 0.2))
                self.assertFalse(app.keepalive.status()["active"])
                self.assertFalse(app.keepalive.status()["enabled"])
                self.assertTrue(app.webui.answers(0.5))

                # 4) Hotspot returns while a-Shell is in BACKGROUND -> stays paused, waiting_for_foreground=True
                current_ifaces["list"] = hotspot_ifaces
                await self._wait_until(lambda: app.api_state()["proxy"]["waiting_for_foreground"])
                await asyncio.sleep(0.2)
                st = app.api_state()
                self.assertTrue(st["proxy"]["paused"])
                self.assertTrue(st["proxy"]["waiting_for_foreground"])
                self.assertFalse(app.keepalive.status()["active"])
                self.assertFalse(socks5._probe_tcp_port("127.0.0.1", sp, 0.2))

                # 5) a-Shell comes to FOREGROUND -> proxy & keepalive fire back up!
                fg_state["value"] = True
                await self._wait_until(lambda: not app.api_state()["proxy"]["paused"])
                self.assertTrue(socks5._probe_tcp_port("127.0.0.1", sp, 0.2))
                self.assertTrue(socks5._probe_tcp_port("127.0.0.1", hp, 0.2))
                self.assertTrue(socks5._probe_tcp_port("127.0.0.1", wp, 0.2))
                self.assertTrue(app.keepalive.status()["active"])
                self.assertFalse(app.api_state()["proxy"]["waiting_for_foreground"])
            finally:
                app.request_stop()
                await asyncio.wait_for(run_task, timeout=4.0)
                if old_home is None:
                    os.environ.pop("IOS_SOCKS_HOME", None)
                else:
                    os.environ["IOS_SOCKS_HOME"] = old_home
                state.remove_tree(tmp)

    async def test_starts_paused_without_hotspot_and_live_toggles(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_hs2_")
        old_home = os.environ.get("IOS_SOCKS_HOME")
        os.environ["IOS_SOCKS_HOME"] = tmp

        hotspot_ifaces = [
            _mk_iface("lo0", socket.AF_INET, "127.0.0.1", "255.0.0.0"),
            _mk_iface("bridge100", socket.AF_INET, "172.20.10.1", "255.255.255.240"),
            _mk_iface("pdp_ip0", socket.AF_INET, "10.99.0.5", "255.255.255.0"),
        ]
        no_hotspot_ifaces = [
            _mk_iface("lo0", socket.AF_INET, "127.0.0.1", "255.0.0.0"),
            _mk_iface("pdp_ip0", socket.AF_INET, "10.99.0.5", "255.255.255.0"),
        ]
        current_ifaces = {"list": no_hotspot_ifaces}

        sp, hp, wp = self._free_ports(3)
        cfg = state.normalize_settings(
            {
                "listen_host": "127.0.0.1",
                "socks_port": sp,
                "http_port": hp,
                "wpad_port": wp,
                "keepalive": True,
                "auto_stop_without_hotspot": True,
            }
        )

        with mock.patch.object(netinfo, "read_interfaces", side_effect=lambda: list(current_ifaces["list"])):
            app = socks5.ProxyApp(
                cfg,
                use_ui=False,
                foreground_probe=lambda: True,
                hotspot_loss_grace=0.5,
                watchdog_interval=0.06,
            )
            app.keepalive = self._make_fake_keepalive()
            app.stats.render_forever = lambda stop_event=None: stop_event.wait()

            run_task = asyncio.create_task(app.run())
            try:
                # 1) Launches paused immediately when Hotspot is OFF
                await self._wait_until(lambda: app.webui.answers(0.2))
                self.assertTrue(app.api_state()["proxy"]["paused"])
                self.assertFalse(app.keepalive.status()["active"])
                self.assertFalse(socks5._probe_tcp_port("127.0.0.1", sp, 0.2))

                # 2) Toggling keepalive ON while paused does NOT activate keepalive yet
                res = await asyncio.to_thread(app.apply_settings, {"keepalive": True})
                self.assertTrue(res["ok"])
                self.assertTrue(app.api_state()["proxy"]["paused"])
                self.assertFalse(app.keepalive.status()["active"])

                # 3) Disabling auto_stop_without_hotspot resumes immediately even without Hotspot
                res2 = await asyncio.to_thread(app.apply_settings, {"auto_stop_without_hotspot": False})
                self.assertTrue(res2["ok"])
                self.assertFalse(app.api_state()["proxy"]["paused"])
                self.assertTrue(socks5._probe_tcp_port("127.0.0.1", sp, 0.2))
                self.assertTrue(app.keepalive.status()["active"])

                # 4) Re-enabling auto_stop_without_hotspot while Hotspot is OFF pauses immediately
                res3 = await asyncio.to_thread(app.apply_settings, {"auto_stop_without_hotspot": True})
                self.assertTrue(res3["ok"])
                self.assertTrue(app.api_state()["proxy"]["paused"])
                self.assertFalse(socks5._probe_tcp_port("127.0.0.1", sp, 0.2))
                self.assertFalse(app.keepalive.status()["active"])

                # 5) Turning Hotspot ON in foreground resumes automatically; respects keepalive=False if set
                res4 = await asyncio.to_thread(app.apply_settings, {"keepalive": False})
                self.assertTrue(res4["ok"])
                current_ifaces["list"] = hotspot_ifaces
                await self._wait_until(lambda: not app.api_state()["proxy"]["paused"])
                self.assertTrue(socks5._probe_tcp_port("127.0.0.1", sp, 0.2))
                self.assertFalse(app.keepalive.status()["active"])
            finally:
                app.request_stop()
                await asyncio.wait_for(run_task, timeout=4.0)
                if old_home is None:
                    os.environ.pop("IOS_SOCKS_HOME", None)
                else:
                    os.environ["IOS_SOCKS_HOME"] = old_home
                state.remove_tree(tmp)

    def test_cli_hotspot_auto_flag(self):
        parser = socks5.build_arg_parser()
        self.assertIsNone(parser.parse_args([]).auto_stop_without_hotspot)
        self.assertIs(parser.parse_args(["--hotspot-auto"]).auto_stop_without_hotspot, True)
        self.assertIs(parser.parse_args(["--auto-stop-without-hotspot"]).auto_stop_without_hotspot, True)
        self.assertIs(parser.parse_args(["--no-hotspot-auto"]).auto_stop_without_hotspot, False)
        self.assertIs(parser.parse_args(["--no-auto-stop-without-hotspot"]).auto_stop_without_hotspot, False)

    async def test_wpad_recovery_does_not_deadlock(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_wpad_rec_")
        old_home = os.environ.get("IOS_SOCKS_HOME")
        os.environ["IOS_SOCKS_HOME"] = tmp
        sp, hp, wp = self._free_ports(3)
        cfg = state.normalize_settings(
            {
                "listen_host": "127.0.0.1",
                "socks_port": sp,
                "http_port": hp,
                "wpad_port": wp,
                "keepalive": False,
                "auto_stop_without_hotspot": False,
            }
        )
        restarted = threading.Event()
        orig_probe = socks5._probe_tcp_port
        fail_wpad = {"on": False}

        def fake_probe(host, port, timeout=1.0):
            if port == wp and fail_wpad["on"]:
                return False
            return orig_probe(host, port, timeout)

        try:
            with mock.patch.object(socks5, "_probe_tcp_port", side_effect=fake_probe):
                app = socks5.ProxyApp(cfg, use_ui=False, watchdog_interval=0.05)
                orig_restart = app.wpad_server.restart

                def tracked_restart():
                    orig_restart()
                    fail_wpad["on"] = False
                    restarted.set()

                app.wpad_server.restart = tracked_restart
                app.stats.render_forever = lambda stop_event=None: stop_event.wait()

                # Trigger immediate probe cycle by simulating wall-clock jump once running
                real_time = time.time
                wall_offset = {"sec": 0.0}

                with mock.patch.object(socks5.time, "time", side_effect=lambda: real_time() + wall_offset["sec"]):
                    run_task = asyncio.create_task(app.run())
                    try:
                        await self._wait_until(lambda: orig_probe("127.0.0.1", wp, 0.2))
                        fail_wpad["on"] = True
                        wall_offset["sec"] = 10.0  # simulate suspension so threshold=1 & immediate probe
                        await self._wait_until(restarted.is_set, timeout=3.0)
                        await self._wait_until(lambda: app.api_state()["network"]["recoveries"] >= 1, timeout=2.0)
                    finally:
                        app.request_stop()
                        await asyncio.wait_for(run_task, timeout=4.0)
        finally:
            if old_home is None:
                os.environ.pop("IOS_SOCKS_HOME", None)
            else:
                os.environ["IOS_SOCKS_HOME"] = old_home
            state.remove_tree(tmp)

    async def test_keepalive_toggle_during_resume_not_lost(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_ka_race_")
        old_home = os.environ.get("IOS_SOCKS_HOME")
        os.environ["IOS_SOCKS_HOME"] = tmp
        hotspot_ifaces = [
            _mk_iface("lo0", socket.AF_INET, "127.0.0.1", "255.0.0.0"),
            _mk_iface("bridge100", socket.AF_INET, "172.20.10.1", "255.255.255.240"),
        ]
        no_hotspot_ifaces = [_mk_iface("lo0", socket.AF_INET, "127.0.0.1", "255.0.0.0")]
        current_ifaces = {"list": no_hotspot_ifaces}
        sp, hp, wp = self._free_ports(3)
        cfg = state.normalize_settings(
            {
                "listen_host": "127.0.0.1",
                "socks_port": sp,
                "http_port": hp,
                "wpad_port": wp,
                "keepalive": True,
                "auto_stop_without_hotspot": True,
            }
        )
        start_entered = asyncio.Event()
        release_start = asyncio.Event()

        try:
            with mock.patch.object(netinfo, "read_interfaces", side_effect=lambda: list(current_ifaces["list"])):
                app = socks5.ProxyApp(
                    cfg,
                    use_ui=False,
                    foreground_probe=lambda: True,
                    hotspot_loss_grace=0.5,
                    watchdog_interval=0.05,
                )
                app.keepalive = self._make_fake_keepalive()
                app.stats.render_forever = lambda stop_event=None: stop_event.wait()
                orig_socks_start = app.socks_server.start

                async def delayed_socks_start():
                    start_entered.set()
                    await release_start.wait()
                    return await orig_socks_start()

                app.socks_server.start = delayed_socks_start

                run_task = asyncio.create_task(app.run())
                try:
                    await self._wait_until(lambda: app.webui.answers(0.2))
                    self.assertTrue(app.api_state()["proxy"]["paused"])

                    # Trigger auto-resume and pause mid-startup
                    current_ifaces["list"] = hotspot_ifaces
                    await asyncio.wait_for(start_entered.wait(), timeout=3.0)

                    # Toggle keepalive OFF from a worker thread while resume is mid-flight
                    apply_task = asyncio.create_task(
                        asyncio.to_thread(app.apply_settings, {"keepalive": False})
                    )
                    await asyncio.sleep(0.08)
                    release_start.set()
                    res = await asyncio.wait_for(apply_task, timeout=4.0)
                    self.assertTrue(res["ok"])

                    await self._wait_until(lambda: not app.api_state()["proxy"]["paused"])
                    self.assertFalse(app.settings["keepalive"])
                    self.assertFalse(app.keepalive.status()["active"])
                    self.assertFalse(app.keepalive.status()["enabled"])
                finally:
                    release_start.set()
                    app.request_stop()
                    await asyncio.wait_for(run_task, timeout=4.0)
        finally:
            if old_home is None:
                os.environ.pop("IOS_SOCKS_HOME", None)
            else:
                os.environ["IOS_SOCKS_HOME"] = old_home
            state.remove_tree(tmp)

    async def test_paused_hotspot_skips_external_ipv6_probe(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_v6pause_")
        old_home = os.environ.get("IOS_SOCKS_HOME")
        os.environ["IOS_SOCKS_HOME"] = tmp
        wifi_with_v6 = [
            _mk_iface("lo0", socket.AF_INET, "127.0.0.1", "255.0.0.0"),
            _mk_iface("en0", socket.AF_INET, "192.168.1.20", "255.255.255.0"),
            _mk_iface("pdp_ip0", socket.AF_INET, "10.99.0.5", "255.255.255.0"),
            _mk_iface("pdp_ip0", socket.AF_INET6, "2001:4860:4860::1234"),
        ]
        sp, hp, wp = self._free_ports(3)
        cfg = state.normalize_settings(
            {
                "listen_host": "127.0.0.1",
                "socks_port": sp,
                "http_port": hp,
                "wpad_port": wp,
                "keepalive": False,
                "auto_stop_without_hotspot": True,
            }
        )
        v6_calls = {"count": 0}

        async def fake_v6_probe(addr, timeout=2.0):
            v6_calls["count"] += 1
            return False, "unreachable"

        try:
            with (
                mock.patch.object(netinfo, "read_interfaces", return_value=list(wifi_with_v6)),
                mock.patch.object(netinfo, "probe_ipv6_connectivity", side_effect=fake_v6_probe),
            ):
                app = socks5.ProxyApp(
                    cfg,
                    use_ui=False,
                    foreground_probe=lambda: True,
                    hotspot_loss_grace=0.5,
                    watchdog_interval=0.05,
                )
                app.stats.render_forever = lambda stop_event=None: stop_event.wait()
                run_task = asyncio.create_task(app.run())
                try:
                    await self._wait_until(lambda: app.webui.answers(0.2))
                    await asyncio.sleep(0.2)
                    self.assertTrue(app.api_state()["proxy"]["paused"])
                    self.assertEqual(v6_calls["count"], 0)
                finally:
                    app.request_stop()
                    await asyncio.wait_for(run_task, timeout=4.0)
        finally:
            if old_home is None:
                os.environ.pop("IOS_SOCKS_HOME", None)
            else:
                os.environ["IOS_SOCKS_HOME"] = old_home
            state.remove_tree(tmp)


class TestWebUIRecovery(unittest.TestCase):
    _opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _wait_until(self, predicate, timeout: float = 3.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.02)
        self.fail("Condition not met within %.1fs" % timeout)

    def test_suspension_restarts_listener_and_reopens_blank_page_only_in_foreground(self):
        port = webui.pick_port()
        key = os.urandom(16).hex()
        fg = {"value": False}
        reopens: list[float] = []
        wakes: list[float] = []
        restarts = {"count": 0}
        real_time = time.time
        wall_offset = {"sec": 0.0}

        ui = webui.WebUI(
            port,
            key,
            lambda: {"ok": True},
            lambda p: {"ok": True},
            on_reopen=lambda: reopens.append(time.monotonic()),
            on_wake=lambda: wakes.append(time.monotonic()),
            foreground_probe=lambda: fg["value"],
            watch_tick=0.03,
            suspend_gap=1.0,
            probe_interval=5.0,
            fg_poll_interval=0.03,
            page_wait=0.15,
            cui_idle=0.2,
        )
        orig_restart = ui.restart
        fail_answers = {"on": False}
        orig_answers = ui.answers

        def fake_answers(timeout=1.5):
            if fail_answers["on"]:
                return False
            return orig_answers(timeout=timeout)

        def tracked_restart():
            orig_restart()
            fail_answers["on"] = False
            restarts["count"] += 1

        ui.answers = fake_answers
        ui.restart = tracked_restart

        with mock.patch.object(webui.time, "time", side_effect=lambda: real_time() + wall_offset["sec"]):
            ui.start()
            try:
                ui.mark_ui_opened()
                time.sleep(0.08)
                self.assertEqual(len(reopens), 0)

                # Simulate iOS suspension waking briefly in the background with a dead listener
                fail_answers["on"] = True
                wall_offset["sec"] = 20.0
                self._wait_until(lambda: restarts["count"] >= 1)
                self.assertTrue(orig_answers(0.5))
                self.assertGreaterEqual(len(wakes), 1)

                # Must NOT reopen internalbrowser while still in background
                time.sleep(0.25)
                self.assertEqual(len(reopens), 0)

                # Passive CLI state check (?passive=1) must NOT suppress blank-page recovery
                req = urllib.request.Request(
                    "http://127.0.0.1:%d/%s/api/state?passive=1" % (port, key),
                    headers={"Host": "127.0.0.1:%d" % port},
                )
                with self._opener.open(req, timeout=2) as resp:
                    self.assertEqual(resp.status, 200)

                # Now Shortcut brings a-Shell to foreground -> even if GET / arrives without JS polling,
                # recovery must STILL fire!
                fg["value"] = True
                req_root = urllib.request.Request(
                    "http://127.0.0.1:%d/%s/" % (port, key),
                    headers={"Host": "127.0.0.1:%d" % port},
                )
                with self._opener.open(req_root, timeout=2) as resp_root:
                    self.assertEqual(resp_root.status, 200)
                self._wait_until(lambda: len(reopens) == 1)
            finally:
                ui.stop()

    def test_reopen_aborted_if_ui_closed_or_backgrounded_during_final_probe(self):
        port = webui.pick_port()
        key = os.urandom(16).hex()
        fg = {"value": True}
        reopens: list[float] = []
        entered_probe = threading.Event()
        release_probe = threading.Event()

        ui = webui.WebUI(
            port,
            key,
            lambda: {"ok": True},
            lambda p: {"ok": True},
            on_reopen=lambda: reopens.append(time.monotonic()),
            foreground_probe=lambda: fg["value"],
            watch_tick=0.03,
            suspend_gap=10.0,
            probe_interval=5.0,
            fg_poll_interval=0.03,
            page_wait=0.12,
            cui_idle=0.5,
        )
        orig_answers = ui.answers
        intercept = {"on": False}

        def blocking_answers(timeout=1.5):
            if intercept["on"]:
                intercept["on"] = False
                entered_probe.set()
                release_probe.wait(timeout=2.0)
            return orig_answers(timeout=timeout)

        ui.answers = blocking_answers
        ui.start()
        try:
            ui.mark_ui_opened()
            time.sleep(0.06)

            # Transition bg -> fg so final probe fires, then dismiss UI while probe is in flight
            fg["value"] = False
            time.sleep(0.08)
            intercept["on"] = True
            fg["value"] = True
            self.assertTrue(entered_probe.wait(timeout=2.0))
            ui.mark_ui_closed()
            release_probe.set()
            time.sleep(0.25)
            self.assertEqual(len(reopens), 0)
            self.assertFalse(ui.is_ui_open())
        finally:
            release_probe.set()
            ui.stop()

    def test_healthy_page_after_suspension_does_not_reopen(self):
        port = webui.pick_port()
        key = os.urandom(16).hex()
        fg = {"value": True}
        reopens: list[float] = []
        real_time = time.time
        wall_offset = {"sec": 0.0}

        ui = webui.WebUI(
            port,
            key,
            lambda: {"ok": True},
            lambda p: {"ok": True},
            on_reopen=lambda: reopens.append(time.monotonic()),
            foreground_probe=lambda: fg["value"],
            watch_tick=0.03,
            suspend_gap=1.0,
            probe_interval=5.0,
            fg_poll_interval=0.03,
            page_wait=0.25,
            cui_idle=0.3,
        )

        with mock.patch.object(webui.time, "time", side_effect=lambda: real_time() + wall_offset["sec"]):
            ui.start()
            try:
                ui.mark_ui_opened()
                time.sleep(0.06)
                wall_offset["sec"] = 15.0
                time.sleep(0.08)

                # Healthy page polls /api/state visibly right after wake
                req = urllib.request.Request(
                    "http://127.0.0.1:%d/%s/api/state" % (port, key),
                    headers={"Host": "127.0.0.1:%d" % port},
                )
                with self._opener.open(req, timeout=2) as resp:
                    self.assertEqual(resp.status, 200)

                time.sleep(0.35)
                self.assertEqual(len(reopens), 0)
            finally:
                ui.stop()

    def test_bg_to_fg_without_suspension_reopens_silent_page_unless_user_closed_to_cui(self):
        port = webui.pick_port()
        key = os.urandom(16).hex()
        fg = {"value": True}
        reopens: list[float] = []

        ui = webui.WebUI(
            port,
            key,
            lambda: {"ok": True},
            lambda p: {"ok": True},
            on_reopen=lambda: reopens.append(time.monotonic()),
            foreground_probe=lambda: fg["value"],
            watch_tick=0.03,
            suspend_gap=10.0,
            probe_interval=5.0,
            fg_poll_interval=0.03,
            page_wait=0.15,
            cui_idle=0.18,
        )
        ui.start()
        try:
            ui.mark_ui_opened()
            time.sleep(0.06)

            # 1) App switches to background then returns (e.g. WebContent killed while keepalive ON)
            fg["value"] = False
            time.sleep(0.08)
            fg["value"] = True
            self._wait_until(lambda: len(reopens) == 1)

            # 2) User dismisses internalbrowser to CUI in foreground -> page sends /api/hidden
            #    and continues hidden polling (?hidden=1) while a-Shell stays in foreground
            req_h = urllib.request.Request(
                "http://127.0.0.1:%d/%s/api/hidden" % (port, key),
                data=b"",
                headers={"Host": "127.0.0.1:%d" % port},
                method="POST",
            )
            with self._opener.open(req_h, timeout=2) as resp:
                self.assertEqual(resp.status, 204)

            # Hidden polls keep arriving without resetting hidden_since
            for _ in range(3):
                time.sleep(0.08)
                req_s = urllib.request.Request(
                    "http://127.0.0.1:%d/%s/api/state?hidden=1" % (port, key),
                    headers={"Host": "127.0.0.1:%d" % port},
                )
                with self._opener.open(req_s, timeout=2) as resp2:
                    self.assertEqual(resp2.status, 200)

            self._wait_until(lambda: not ui.is_ui_open())

            # Switching apps and returning does NOT pop internalbrowser back up
            fg["value"] = False
            time.sleep(0.08)
            fg["value"] = True
            time.sleep(0.25)
            self.assertEqual(len(reopens), 1)

            # Explicitly reopening UI re-arms recovery
            ui.mark_ui_opened()
            fg["value"] = False
            time.sleep(0.08)
            fg["value"] = True
            self._wait_until(lambda: len(reopens) == 2)
        finally:
            ui.stop()

    def test_check_existing_instance_retries_during_webui_recovery(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_retry_")
        old_home = os.environ.get("IOS_SOCKS_HOME")
        os.environ["IOS_SOCKS_HOME"] = tmp
        port = webui.pick_port()
        key = os.urandom(16).hex()
        ui = webui.WebUI(port, key, lambda: {"ok": True}, lambda p: {"ok": True})
        try:
            state.save_running(port, key)
            # Start the WebUI listener 180ms later, simulating recovery after iOS suspension
            starter = threading.Timer(0.18, ui.start)
            starter.start()
            try:
                found = socks5._check_existing_instance(retry_window=1.2, retry_delay=0.05)
                self.assertIsNotNone(found)
                self.assertEqual(found[0], port)
                self.assertEqual(found[1], key)
            finally:
                starter.cancel()
                starter.join(timeout=1.0)
                ui.stop()
        finally:
            if old_home is None:
                os.environ.pop("IOS_SOCKS_HOME", None)
            else:
                os.environ["IOS_SOCKS_HOME"] = old_home
            state.remove_tree(tmp)

    def test_pending_check_in_background_respects_fg_poll_interval(self):
        port = webui.pick_port()
        key = os.urandom(16).hex()
        fg_calls = {"count": 0}
        real_time = time.time
        wall_offset = {"sec": 0.0}

        def count_fg():
            fg_calls["count"] += 1
            return False

        ui = webui.WebUI(
            port,
            key,
            lambda: {"ok": True},
            lambda p: {"ok": True},
            on_reopen=lambda: None,
            foreground_probe=count_fg,
            watch_tick=0.02,
            suspend_gap=1.0,
            probe_interval=5.0,
            fg_poll_interval=0.2,
            page_wait=0.15,
        )
        with mock.patch.object(webui.time, "time", side_effect=lambda: real_time() + wall_offset["sec"]):
            ui.start()
            try:
                ui.mark_ui_opened()
                time.sleep(0.06)
                wall_offset["sec"] = 20.0  # trigger suspension -> pending_check=True while backgrounded
                time.sleep(0.06)
                before = fg_calls["count"]
                time.sleep(0.32)
                delta = fg_calls["count"] - before
                # At fg_poll_interval=0.2s over 0.32s: ~1-3 polls, NOT ~16 (watch_tick=0.02s)
                self.assertLessEqual(delta, 4)
            finally:
                ui.stop()

    def test_submenu_visibility_poll_before_fg_detect_does_not_false_reopen(self):
        port = webui.pick_port()
        key = os.urandom(16).hex()
        fg = {"value": True}
        reopens: list[float] = []

        ui = webui.WebUI(
            port,
            key,
            lambda: {"ok": True},
            lambda p: {"ok": True},
            on_reopen=lambda: reopens.append(time.monotonic()),
            foreground_probe=lambda: fg["value"],
            watch_tick=0.02,
            suspend_gap=10.0,
            probe_interval=5.0,
            fg_poll_interval=0.18,
            page_wait=0.15,
            cui_idle=0.4,
        )
        ui.start()
        try:
            ui.mark_ui_opened()
            time.sleep(0.05)
            # Go to background and let watchdog observe background state
            fg["value"] = False
            time.sleep(0.24)
            # App returns to foreground and JS visibilitychange immediately sends a visible poll
            # BEFORE watchdog's next fg_poll_interval tick
            fg["value"] = True
            req = urllib.request.Request(
                "http://127.0.0.1:%d/%s/api/state" % (port, key),
                headers={"Host": "127.0.0.1:%d" % port},
            )
            with self._opener.open(req, timeout=2) as resp:
                self.assertEqual(resp.status, 200)
            # Wait past fg_poll_interval + page_wait with no further polls (simulating 3s submenu poll)
            time.sleep(0.45)
            self.assertEqual(len(reopens), 0)
        finally:
            ui.stop()


class TestFastStartup(unittest.IsolatedAsyncioTestCase):
    async def _wait_until(self, predicate, timeout: float = 4.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            await asyncio.sleep(0.02)
        self.fail("Condition not met within %.1fs" % timeout)

    def _free_ports(self, n: int) -> list[int]:
        ports: list[int] = []
        socks: list[socket.socket] = []
        try:
            for _ in range(n):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.bind(("127.0.0.1", 0))
                ports.append(s.getsockname()[1])
                socks.append(s)
        finally:
            for s in socks:
                s.close()
        return ports

    def test_no_getfqdn_on_wpad_and_webui_bind(self):
        wp, ui_port = self._free_ports(2)
        key = os.urandom(16).hex()
        params = {
            "proxy_host": "172.20.10.1",
            "socks_port": 9876,
            "http_port": 9877,
            "tailnet_dns_suffixes": ["ts.net"],
            "tailnet_routes": [],
            "plain_hostnames_via_phone": True,
        }
        wpad = socks5.WpadServer("127.0.0.1", wp, lambda: params)
        ui = webui.WebUI(ui_port, key, lambda: {"ok": True}, lambda p: {"ok": True})
        with mock.patch.object(socket, "getfqdn", side_effect=AssertionError("getfqdn must not run on bind")):
            wpad.start()
            ui.start()
            try:
                self.assertTrue(ui.answers(0.5))
                self.assertTrue(socks5._probe_tcp_port("127.0.0.1", wp, 0.5))
            finally:
                wpad.stop()
                ui.stop()

    def test_stale_running_file_dead_pid_skips_retry_window(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_stale_")
        old_home = os.environ.get("IOS_SOCKS_HOME")
        old_term = os.environ.get("TERM_PROGRAM")
        os.environ["IOS_SOCKS_HOME"] = tmp
        try:
            dead_port = self._free_ports(1)[0]
            key = os.urandom(16).hex()

            # 1) Desktop dead PID (99999999) skips 2.0s retry loop immediately
            os.environ.pop("TERM_PROGRAM", None)
            state.save_running(dead_port, key, pid=99999999)
            t0 = time.monotonic()
            found = socks5._check_existing_instance(retry_window=2.0, retry_delay=0.15)
            elapsed = time.monotonic() - t0
            self.assertIsNone(found)
            self.assertLess(elapsed, 0.4)

            # 2) a-Shell mismatched PID (previous iOS process killed) skips 2.0s retry loop immediately
            os.environ["TERM_PROGRAM"] = "a-Shell"
            state.save_running(dead_port, key, pid=os.getpid() + 1)
            t1 = time.monotonic()
            found2 = socks5._check_existing_instance(retry_window=2.0, retry_delay=0.15)
            elapsed2 = time.monotonic() - t1
            self.assertIsNone(found2)
            self.assertLess(elapsed2, 0.4)
        finally:
            if old_home is None:
                os.environ.pop("IOS_SOCKS_HOME", None)
            else:
                os.environ["IOS_SOCKS_HOME"] = old_home
            if old_term is None:
                os.environ.pop("TERM_PROGRAM", None)
            else:
                os.environ["TERM_PROGRAM"] = old_term
            state.remove_tree(tmp)

    async def test_keepalive_does_not_block_startup(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_fast_")
        old_home = os.environ.get("IOS_SOCKS_HOME")
        os.environ["IOS_SOCKS_HOME"] = tmp
        hotspot_ifaces = [
            _mk_iface("lo0", socket.AF_INET, "127.0.0.1", "255.0.0.0"),
            _mk_iface("bridge100", socket.AF_INET, "172.20.10.1", "255.255.255.240"),
            _mk_iface("pdp_ip0", socket.AF_INET, "10.99.0.5", "255.255.255.0"),
        ]
        sp, hp, wp = self._free_ports(3)
        cfg = state.normalize_settings(
            {
                "listen_host": "127.0.0.1",
                "socks_port": sp,
                "http_port": hp,
                "wpad_port": wp,
                "keepalive": True,
                "auto_stop_without_hotspot": True,
            }
        )
        ka_release = threading.Event()

        class SlowSilence:
            def __init__(self):
                ka_release.wait(timeout=2.0)

            def check(self):
                return False

            def close(self):
                pass

        try:
            with mock.patch.object(netinfo, "read_interfaces", return_value=list(hotspot_ifaces)):
                app = socks5.ProxyApp(cfg, use_ui=False, watchdog_interval=0.5)
                app.keepalive = awake.KeepAlive(silence_factory=SlowSilence, poll_interval=0.1)
                app.stats.render_forever = lambda stop_event=None: stop_event.wait()

                t0 = time.monotonic()
                run_task = asyncio.create_task(app.run())
                try:
                    await self._wait_until(
                        lambda: socks5._probe_tcp_port("127.0.0.1", sp, 0.2) and app.webui.answers(0.2),
                        timeout=1.5,
                    )
                    startup_elapsed = time.monotonic() - t0
                    self.assertLess(startup_elapsed, 0.4)
                    self.assertTrue(socks5._probe_tcp_port("127.0.0.1", hp, 0.2))
                    self.assertTrue(socks5._probe_tcp_port("127.0.0.1", wp, 0.2))

                    # Keepalive is initializing asynchronously without blocking launch
                    ka_st = app.keepalive.status()
                    self.assertTrue(ka_st["enabled"])
                    self.assertTrue(ka_st["starting"])
                    self.assertFalse(ka_st["active"])

                    # Release keepalive and verify it activates cleanly
                    ka_release.set()
                    await self._wait_until(lambda: app.keepalive.status()["active"])
                    self.assertFalse(app.keepalive.status()["starting"])
                finally:
                    ka_release.set()
                    app.request_stop()
                    await asyncio.wait_for(run_task, timeout=4.0)
        finally:
            if old_home is None:
                os.environ.pop("IOS_SOCKS_HOME", None)
            else:
                os.environ["IOS_SOCKS_HOME"] = old_home
            state.remove_tree(tmp)

    async def test_routing_toggle_during_resume_applied_immediately(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_rt_race_")
        old_home = os.environ.get("IOS_SOCKS_HOME")
        os.environ["IOS_SOCKS_HOME"] = tmp
        hotspot_ifaces = [
            _mk_iface("lo0", socket.AF_INET, "127.0.0.1", "255.0.0.0"),
            _mk_iface("bridge100", socket.AF_INET, "172.20.10.1", "255.255.255.240"),
            _mk_iface("pdp_ip0", socket.AF_INET, "10.99.0.5", "255.255.255.0"),
        ]
        no_hotspot_ifaces = [_mk_iface("lo0", socket.AF_INET, "127.0.0.1", "255.0.0.0")]
        current_ifaces = {"list": no_hotspot_ifaces}
        sp, hp, wp = self._free_ports(3)
        cfg = state.normalize_settings(
            {
                "listen_host": "127.0.0.1",
                "socks_port": sp,
                "http_port": hp,
                "wpad_port": wp,
                "keepalive": False,
                "auto_stop_without_hotspot": True,
                "outgoing_routing": "system",
            }
        )
        start_entered = asyncio.Event()
        release_start = asyncio.Event()
        try:
            with mock.patch.object(netinfo, "read_interfaces", side_effect=lambda: list(current_ifaces["list"])):
                app = socks5.ProxyApp(
                    cfg,
                    use_ui=False,
                    foreground_probe=lambda: True,
                    hotspot_loss_grace=0.5,
                    watchdog_interval=0.5,
                )
                app.stats.render_forever = lambda stop_event=None: stop_event.wait()
                orig_socks_start = app.socks_server.start

                async def delayed_socks_start():
                    start_entered.set()
                    await release_start.wait()
                    return await orig_socks_start()

                app.socks_server.start = delayed_socks_start
                run_task = asyncio.create_task(app.run())
                try:
                    await self._wait_until(lambda: app.webui.answers(0.2))
                    self.assertTrue(app.api_state()["proxy"]["paused"])

                    current_ifaces["list"] = hotspot_ifaces
                    app._notify_watchdog()
                    await asyncio.wait_for(start_entered.wait(), timeout=3.0)

                    # Switch to pinned while resume is awaiting listener startup AND verify
                    # routing is pushed to both proxy servers even before keepalive finishes
                    apply_task = asyncio.create_task(
                        asyncio.to_thread(app.apply_settings, {"outgoing_routing": "pinned"})
                    )
                    await self._wait_until(
                        lambda: app.socks_server.pinned_mode and app.http_server.pinned_mode
                    )
                    self.assertEqual(app.socks_server.connect_host_ipv4, "10.99.0.5")
                    release_start.set()
                    res = await asyncio.wait_for(apply_task, timeout=4.0)
                    self.assertTrue(res["ok"])
                    self.assertTrue(app.socks_server.pinned_mode)
                    self.assertTrue(app.http_server.pinned_mode)
                    self.assertEqual(app.socks_server.connect_host_ipv4, "10.99.0.5")
                finally:
                    release_start.set()
                    app.request_stop()
                    await asyncio.wait_for(run_task, timeout=4.0)
        finally:
            if old_home is None:
                os.environ.pop("IOS_SOCKS_HOME", None)
            else:
                os.environ["IOS_SOCKS_HOME"] = old_home
            state.remove_tree(tmp)

    async def test_paused_startup_skips_dnspython_resolver_construction(self):
        tmp = tempfile.mkdtemp(prefix="iossocks_paused_dns_")
        old_home = os.environ.get("IOS_SOCKS_HOME")
        os.environ["IOS_SOCKS_HOME"] = tmp
        wifi_with_cell = [
            _mk_iface("lo0", socket.AF_INET, "127.0.0.1", "255.0.0.0"),
            _mk_iface("en0", socket.AF_INET, "192.168.1.20", "255.255.255.0"),
            _mk_iface("pdp_ip0", socket.AF_INET, "10.99.0.5", "255.255.255.0"),
        ]
        sp, hp, wp = self._free_ports(3)
        cfg = state.normalize_settings(
            {
                "listen_host": "127.0.0.1",
                "socks_port": sp,
                "http_port": hp,
                "wpad_port": wp,
                "keepalive": False,
                "auto_stop_without_hotspot": True,
            }
        )
        resolver_calls = {"count": 0}
        try:
            with mock.patch.object(netinfo, "read_interfaces", return_value=list(wifi_with_cell)):
                app = socks5.ProxyApp(cfg, use_ui=False, foreground_probe=lambda: True, watchdog_interval=0.05)
                orig_build = app._build_resolver_servers

                def counted_build(use_sys):
                    resolver_calls["count"] += 1
                    return orig_build(use_sys)

                app._build_resolver_servers = counted_build
                app.stats.render_forever = lambda stop_event=None: stop_event.wait()
                run_task = asyncio.create_task(app.run())
                try:
                    await self._wait_until(lambda: app.webui.answers(0.2))
                    await asyncio.sleep(0.15)
                    self.assertTrue(app.api_state()["proxy"]["paused"])
                    self.assertEqual(resolver_calls["count"], 0)
                finally:
                    app.request_stop()
                    await asyncio.wait_for(run_task, timeout=4.0)
        finally:
            if old_home is None:
                os.environ.pop("IOS_SOCKS_HOME", None)
            else:
                os.environ["IOS_SOCKS_HOME"] = old_home
            state.remove_tree(tmp)

    def test_dashboard_html_inlines_safe_initial_state(self):
        port = webui.pick_port()
        key = os.urandom(16).hex()
        ui = webui.WebUI(
            port,
            key,
            lambda: {
                "version": VERSION,
                "app_name": "</script><script>alert(1)</script>",
                "network": {"proxy_host": "172.20.10.1"},
            },
            lambda p: {"ok": True},
        )
        ui.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open("http://127.0.0.1:%d/%s/" % (port, key), timeout=2) as resp:
                html_body = resp.read().decode("utf-8")
            self.assertIn('"proxy_host": "172.20.10.1"', html_body)
            self.assertNotIn("</script><script>alert(1)</script>", html_body)
            self.assertIn("\\u003c/script>", html_body)
            # GET / must NOT mark shown_at (only JS-initiated /api/state proves JS is alive)
            self.assertEqual(ui._shown_at, 0.0)
        finally:
            ui.stop()

    def test_startup_import_budget(self):
        code = (
            "import sys; sys.path.insert(0, %r); import socks5; "
            "bad = [m for m in ('http.server', 'urllib.request', 'tarfile', 'argparse', 'lib.updater', 'lib.qr', 'html') if m in sys.modules]; "
            "print(','.join(bad))" % ROOT
        )
        out = subprocess.check_output([sys.executable, "-c", code], text=True, timeout=10).strip()
        self.assertEqual(out, "", "Unexpected heavy modules imported at startup: %s" % out)

        # Command launcher --version must not import asyncio
        ver_code = (
            "import runpy, sys\n"
            "sys.path.insert(0, %r)\n"
            "sys.argv = [%r, '--version']\n"
            "try:\n"
            "    runpy.run_path(%r, run_name='__main__')\n"
            "except SystemExit as e:\n"
            "    assert e.code == 0\n"
            "assert 'asyncio' not in sys.modules, 'asyncio imported for --version'\n"
            % (ROOT, os.path.join(ROOT, "lib", "command.py"), os.path.join(ROOT, "lib", "command.py"))
        )
        out2 = subprocess.check_output([sys.executable, "-c", ver_code], text=True, timeout=10)
        self.assertIn(VERSION, out2)

    async def test_http_proxy_post_body_and_edge_cases(self):
        received = {"req": b""}

        async def origin(reader, writer):
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
                body = await asyncio.wait_for(reader.readexactly(5), timeout=2.0)
                received["req"] = head + body
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        orig_srv = await asyncio.start_server(origin, "127.0.0.1", 0)
        orig_port = orig_srv.sockets[0].getsockname()[1]
        srv = AsyncProxyServer(AsyncHTTPProxyHandler, listen_hosts="127.0.0.1", listen_port=0, idle_timeout=5.0)
        raw = await srv.start()
        port = raw.sockets[0].getsockname()[1]
        try:
            # 1) POST with body + duplicate Cookie headers preserved
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(
                (
                    "POST http://127.0.0.1:%d/submit?a=1 HTTP/1.1\r\n"
                    "Host: 127.0.0.1:%d\r\n"
                    "Cookie: k1=v1\r\n"
                    "Cookie: k2=v2\r\n"
                    "Content-Length: 5\r\n\r\n"
                    "hello" % (orig_port, orig_port)
                ).encode()
            )
            w.write_eof()
            await w.drain()
            resp = await asyncio.wait_for(r.read(), timeout=3.0)
            self.assertIn(b"200 OK", resp)
            self.assertIn(b"POST /submit?a=1 HTTP/1.1", received["req"])
            self.assertIn(b"Cookie: k1=v1", received["req"])
            self.assertIn(b"Cookie: k2=v2", received["req"])
            self.assertTrue(received["req"].endswith(b"hello"))
            w.close()
            await w.wait_closed()

            # 2) Bad scheme -> 400
            r2, w2 = await asyncio.open_connection("127.0.0.1", port)
            w2.write(b"GET ftp://example.com/file HTTP/1.1\r\nHost: example.com\r\n\r\n")
            await w2.drain()
            err2 = await asyncio.wait_for(r2.read(), timeout=3.0)
            self.assertIn(b"400 Bad Request", err2)
            w2.close()
            await w2.wait_closed()

            # 3) Too many headers -> 431
            r3, w3 = await asyncio.open_connection("127.0.0.1", port)
            w3.write(b"GET http://127.0.0.1/ HTTP/1.1\r\n" + (b"X-Pad: 1\r\n" * 260) + b"\r\n")
            await w3.drain()
            err3 = await asyncio.wait_for(r3.read(), timeout=3.0)
            self.assertIn(b"431", err3)
            w3.close()
            await w3.wait_closed()
        finally:
            await srv.stop()
            orig_srv.close()
            await orig_srv.wait_closed()


if __name__ == "__main__":
    unittest.main()
