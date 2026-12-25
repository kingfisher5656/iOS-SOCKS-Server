"""Comprehensive test suite for iOS-SOCKS-Server (a-Shell, keepalive, proxy core, Web UI, installer)."""

import asyncio
import io
import json
import os
import plistlib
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
from lib import BRANCH, VERSION, ashell, awake, clashmi, home, ifaddrs, netinfo, qr, singbox, state, status, updater, validate, webui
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


class TestHomeProfile(unittest.TestCase):
    def test_profile_and_png(self):
        old = os.environ.get("APPNAME")
        try:
            os.environ["APPNAME"] = "a-Shell-mini"
            raw = home.build_profile()
            parsed = plistlib.loads(raw)
            clip = parsed["PayloadContent"][0]
            self.assertEqual(clip["PayloadType"], "com.apple.webClip.managed")
            self.assertEqual(clip["URL"], "ashellmini://socks5")
            self.assertTrue(clip["FullScreen"])
            self.assertTrue(clip["Icon"].startswith(b"\x89PNG\r\n\x1a\n"))

            os.environ["APPNAME"] = "a-Shell"
            parsed2 = plistlib.loads(home.build_profile())
            self.assertEqual(parsed2["PayloadContent"][0]["URL"], "ashellplus://socks5")
        finally:
            if old is None:
                os.environ.pop("APPNAME", None)
            else:
                os.environ["APPNAME"] = old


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

            # sing-box profile JSON and 1-click setup page
            req_sb_json = urllib.request.Request(
                "http://127.0.0.1:%d/singbox.json" % port,
                headers={"Host": "172.20.10.1:%d" % port},
            )
            with self._opener.open(req_sb_json, timeout=2) as resp_sb_json:
                self.assertIn("application/json", resp_sb_json.headers.get("Content-Type", ""))
                sb_cfg = json.loads(resp_sb_json.read().decode())
            self.assertEqual(sb_cfg["outbounds"][2]["server"], "172.20.10.1")
            self.assertEqual(sb_cfg["outbounds"][2]["server_port"], 9876)

            req_sb_page = urllib.request.Request(
                "http://127.0.0.1:%d/singbox" % port,
                headers={"Host": "172.20.10.1:%d" % port},
            )
            with self._opener.open(req_sb_page, timeout=2) as resp_sb_page:
                self.assertIn("text/html", resp_sb_page.headers.get("Content-Type", ""))
                sb_page_body = resp_sb_page.read().decode()
            expected_sb_link = singbox.install_uri("172.20.10.1", port)
            self.assertIn('href="%s"' % expected_sb_link.replace("&", "&amp;"), sb_page_body)
            self.assertIn("Add to sing-box (1-Click)", sb_page_body)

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

    def test_singbox_uris_config_and_github_pages_in_sync(self):
        self.assertEqual(singbox.profile_url("172.20.10.1", 8088), "http://172.20.10.1:8088/singbox.json")
        self.assertEqual(singbox.setup_url("fd7a:115c:a1e0::1", 8088), "http://[fd7a:115c:a1e0::1]:8088/singbox")
        deep = singbox.install_uri("172.20.10.1", 8088)
        self.assertEqual(
            deep,
            "sing-box://import-remote-profile?url=http%3A%2F%2F172.20.10.1%3A8088%2Fsingbox.json#iPhone-SOCKS5",
        )

        # IPv6 + Tailscale routes + sanitization
        cfg6 = singbox.render_config(
            "[fd7a:115c:a1e0::1]",
            9876,
            tailnet_dns_suffixes=["ts.net", "bad,suffix\ninjected"],
            tailnet_routes=["10.0.0.0/8"],
        )
        outbounds = {o["tag"]: o for o in cfg6["outbounds"]}
        self.assertEqual(outbounds["iPhone-SOCKS5"]["server"], "fd7a:115c:a1e0::1")
        self.assertEqual(outbounds["iPhone-SOCKS5"]["server_port"], 9876)
        self.assertTrue(outbounds["Proxy"]["interrupt_exist_connections"])
        self.assertTrue(outbounds["Auto"]["interrupt_exist_connections"])
        self.assertEqual(outbounds["Auto"]["type"], "urltest")
        self.assertEqual(outbounds["Auto"]["outbounds"], ["iPhone-SOCKS5", "direct"])
        self.assertEqual(outbounds["Auto"]["url"], "https://cp.cloudflare.com/generate_204")
        self.assertEqual(outbounds["Auto"]["interval"], "20s")

        # No 10.7.0.1 loopback (dropped by sing-box MT on iOS)
        rendered6 = json.dumps(cfg6)
        self.assertNotIn("10.7.0.1", rendered6)
        self.assertNotIn("injected", rendered6)

        # Modern 1.12+ DNS (no empty detour to direct, no deprecated top-level fakeip)
        dns_servers = {s["tag"]: s for s in cfg6["dns"]["servers"]}
        self.assertNotIn("detour", dns_servers["dns-local"])
        self.assertEqual(dns_servers["dns-remote"]["detour"], "Proxy")
        self.assertEqual(dns_servers["dns-fakeip"]["type"], "fakeip")
        self.assertNotIn("fakeip", cfg6["dns"])
        # localhost and .lan/.local must be separate DNS rules (not AND-ed in one rule)
        for rule in cfg6["dns"]["rules"]:
            self.assertFalse("domain" in rule and "domain_suffix" in rule)

        # TUN omits deprecated stack / interface_name
        tun = cfg6["inbounds"][0]
        self.assertEqual(tun["type"], "tun")
        self.assertNotIn("stack", tun)
        self.assertNotIn("interface_name", tun)
        self.assertTrue(tun["auto_route"])

        # Tailscale subnet route must precede private LAN direct rule
        rules = cfg6["route"]["rules"]
        ts_idx = next(i for i, r in enumerate(rules) if r.get("ip_cidr") == ["10.0.0.0/8"])
        lan_idx = next(i for i, r in enumerate(rules) if "192.168.0.0/16" in r.get("ip_cidr", []))
        self.assertLess(ts_idx, lan_idx)
        self.assertEqual(rules[ts_idx]["outbound"], "Proxy")
        self.assertEqual(rules[lan_idx]["outbound"], "direct")
        # Private LAN rule must not hijack Tailscale CGNAT / ULA
        self.assertNotIn("100.64.0.0/10", rules[lan_idx]["ip_cidr"])

        # Domain host bypass adds DNS-local + route-direct rules
        cfg_dom = singbox.render_config("my-phone.local", 9876)
        self.assertTrue(
            any(r.get("domain") == ["my-phone.local"] and r.get("server") == "dns-local" for r in cfg_dom["dns"]["rules"])
        )
        self.assertTrue(
            any(r.get("domain") == ["my-phone.local"] and r.get("outbound") == "direct" for r in cfg_dom["route"]["rules"])
        )

        # Static docs/singbox.json, docs/singbox.html, and README.md in sync
        docs_dir = os.path.join(ROOT, "docs")
        with open(os.path.join(docs_dir, "singbox.json"), "r", encoding="utf-8") as f:
            static_json = f.read()
        self.assertEqual(static_json, singbox.render_json("172.20.10.1", 9876))

        pages_base = "https://kingfisher5656.github.io/iOS-SOCKS-Server"
        expected_json_url = pages_base + "/singbox.json"
        expected_deep = singbox.install_uri_for_url(expected_json_url)
        with open(os.path.join(docs_dir, "singbox.html"), "r", encoding="utf-8") as f:
            sb_html = f.read()
        self.assertIn('href="%s"' % expected_deep, sb_html)
        self.assertIn(expected_json_url, sb_html)
        self.assertIn('href="./singbox.json"', sb_html)
        self.assertIn("'socks5-gui-dev': 'iPhone-SOCKS5-dev'", sb_html)

        with open(os.path.join(ROOT, "README.md"), "r", encoding="utf-8") as f:
            readme = f.read()
        expected_sb_page_url = (
            pages_base + "/singbox.html"
            if BRANCH == "socks5-gui"
            else pages_base + "/singbox.html?branch=" + BRANCH
        )
        self.assertIn(expected_sb_page_url, readme)
        self.assertIn("[![Clash Mi]", readme)
        self.assertIn("[![sing-box]", readme)

    def test_webui_security_and_actions(self):
        port = webui.pick_port()
        key = os.urandom(16).hex()
        seen_actions = []

        def on_action(payload):
            seen_actions.append(payload)
            if payload.get("action") == "add_home":
                return {"ok": True, "url": ui.create_profile_url(), "opened": False}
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

            # Profile download
            res = webui.ask_running(port, key, "api/action", {"action": "add_home"})
            self.assertTrue(res["ok"])
            with self._opener.open(res["url"], timeout=2) as resp:
                self.assertEqual(resp.headers.get("Content-Type"), home.PROFILE_MIME)
                prof = plistlib.loads(resp.read())
                self.assertEqual(prof["PayloadType"], "Configuration")

            # Clash Mi SVG QR endpoints
            for kind in ("page", "clash"):
                with self._opener.open("http://127.0.0.1:%d/%s/api/qr?kind=%s" % (port, key, kind), timeout=2) as qr_resp:
                    self.assertIn("image/svg+xml", qr_resp.headers.get("Content-Type", ""))
                    self.assertIn("<svg ", qr_resp.read().decode())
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
                # 1) Starts active while Hotspot is ON
                await self._wait_until(lambda: socks5._probe_tcp_port("127.0.0.1", sp, 0.2))
                self.assertTrue(socks5._probe_tcp_port("127.0.0.1", hp, 0.2))
                self.assertTrue(socks5._probe_tcp_port("127.0.0.1", wp, 0.2))
                self.assertTrue(app.keepalive.status()["active"])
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


if __name__ == "__main__":
    unittest.main()
