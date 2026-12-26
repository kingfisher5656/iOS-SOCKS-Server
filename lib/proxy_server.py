"""General base class for async TCP/UDP proxies with dynamic routing and idle timeouts."""

import asyncio
import logging
import socket
from dataclasses import dataclass
from enum import IntEnum
from typing import Callable, Optional, Sequence, Type

from . import status

logger = logging.getLogger("proxy")

SocketAddress = tuple[str, int]
Connection = tuple[asyncio.StreamReader, asyncio.StreamWriter]


def _choose_addr(addrs: list[str]) -> str:
    import random

    return random.choice(addrs)


def af_by_address(domain: str) -> int | None:
    try:
        socket.inet_pton(socket.AF_INET, domain)
        return socket.AF_INET
    except OSError:
        pass

    try:
        socket.inet_pton(socket.AF_INET6, domain)
        return socket.AF_INET6
    except OSError:
        return None


def configure_tcp_socket(writer: asyncio.StreamWriter) -> None:
    """Enable TCP_NODELAY and SO_KEEPALIVE on an active StreamWriter's socket."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass


async def safe_close_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    try:
        if not writer.is_closing():
            writer.close()
        await writer.wait_closed()
    except OSError:
        pass
    except Exception:
        pass


@dataclass
class GenericAddress:
    ipv4: SocketAddress | None = None
    ipv6: SocketAddress | None = None


HAPPY_EYEBALLS_DELAY = 0.05  # seconds
CONNECT_TIMEOUT = 75         # seconds
DEFAULT_IDLE_TIMEOUT = 1800  # seconds


class _ActivityTracker:
    __slots__ = ("last",)

    def __init__(self, now: float) -> None:
        self.last = now

    def touch(self, now: float) -> None:
        self.last = now


async def forwarder_loop(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    stat_fn: Callable[[int], None],
    idle_timeout: float | None = DEFAULT_IDLE_TIMEOUT,
    activity: _ActivityTracker | None = None,
    *,
    external_idle: bool = False,
) -> None:
    loop = asyncio.get_running_loop()
    if activity is None:
        activity = _ActivityTracker(loop.time())
    poll = (
        None
        if external_idle
        else (min(float(idle_timeout), 60.0) if (idle_timeout and idle_timeout > 0) else None)
    )
    eof_clean = False
    try:
        while True:
            if poll is not None:
                try:
                    buf = await asyncio.wait_for(reader.read(65536), timeout=poll)
                except asyncio.TimeoutError:
                    if loop.time() - activity.last >= idle_timeout:
                        break
                    continue
            else:
                buf = await reader.read(65536)
            if not buf:
                eof_clean = True
                break
            now = loop.time()
            activity.last = now
            stat_fn(len(buf))
            writer.write(buf)
            await writer.drain()
            activity.last = loop.time()
    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, OSError):
        pass
    finally:
        if eof_clean and writer.can_write_eof() and not writer.is_closing():
            try:
                writer.write_eof()
            except OSError:
                await safe_close_writer(writer)
        else:
            await safe_close_writer(writer)


# XXX: should make this a more generic address type enum and convert from socks5
class Socks5AddressType(IntEnum):
    IPV4 = 1
    DOMAIN = 3
    IPV6 = 4


class CustomSourceAddressResolver:
    """Async dnspython resolver bound to a specific source IP without mutating callers."""

    def __init__(
        self,
        resolver_or_servers,
        connect_host_ipv4: str | None,
        connect_host_ipv6: str | None,
    ):
        from dns import asyncresolver, resolver as dns_resolver

        if isinstance(resolver_or_servers, (list, tuple)):
            raw_servers = list(resolver_or_servers)
        else:
            raw_servers = list(getattr(resolver_or_servers, "nameservers", ()))

        self.resolver = asyncresolver.Resolver(configure=False)
        if hasattr(dns_resolver, "LRUCache"):
            self.resolver.cache = dns_resolver.LRUCache(max_size=512)
        self.resolver_source: str | None = None

        if connect_host_ipv4 is not None or connect_host_ipv6 is not None:
            resolvers_by_af: dict[int, list[str]] = {
                socket.AF_INET: [],
                socket.AF_INET6: [],
            }
            for ns in raw_servers:
                af = af_by_address(str(ns))
                if af in resolvers_by_af:
                    resolvers_by_af[af].append(str(ns))

            if resolvers_by_af[socket.AF_INET] and connect_host_ipv4 is not None:
                self.resolver_source = connect_host_ipv4
                self.resolver.nameservers = resolvers_by_af[socket.AF_INET]
            elif resolvers_by_af[socket.AF_INET6] and connect_host_ipv6 is not None:
                self.resolver_source = connect_host_ipv6
                self.resolver.nameservers = resolvers_by_af[socket.AF_INET6]
            else:
                raise ValueError("Resolver does not have any suitable nameservers")
        else:
            valid = [str(ns) for ns in raw_servers if af_by_address(str(ns)) is not None]
            if not valid:
                raise ValueError("Resolver does not have any suitable nameservers")
            self.resolver.nameservers = valid

    async def resolve_ipv4(self, domain: str) -> list[str]:
        answer = await self.resolver.resolve(
            domain, "A", source=self.resolver_source
        )
        return [rr.address for rr in answer]

    async def resolve_ipv6(self, domain: str) -> list[str]:
        answer = await self.resolver.resolve(
            domain, "AAAA", source=self.resolver_source
        )
        return [rr.address for rr in answer]


class DefaultAddressResolver:
    async def resolve_ipv4(self, addr: str) -> list[str]:
        info = await asyncio.get_running_loop().getaddrinfo(
            addr, None, family=socket.AF_INET
        )
        return list({item[4][0] for item in info})

    async def resolve_ipv6(self, addr: str) -> list[str]:
        info = await asyncio.get_running_loop().getaddrinfo(
            addr, None, family=socket.AF_INET6
        )
        return list({item[4][0] for item in info})


class SplitAddressResolver:
    """Resolves names under `system_suffixes` (and, if `plain_hostnames`, bare names
    such as "nas") with the system resolver and everything else with `default`.

    On iOS the system resolver is where Tailscale's MagicDNS answers, so tailnet
    names keep working when the proxy otherwise uses its own DNS servers.
    """

    def __init__(
        self,
        default: "CustomSourceAddressResolver | DefaultAddressResolver",
        system_suffixes: Sequence[str],
        plain_hostnames: bool,
    ):
        self.default = default
        self.system = DefaultAddressResolver()
        self.system_suffixes = [
            s.strip(".").lower() for s in system_suffixes if s.strip(".")
        ]
        self.plain_hostnames = plain_hostnames

    def _pick(
        self, domain: str
    ) -> "CustomSourceAddressResolver | DefaultAddressResolver":
        name = domain.rstrip(".").lower()
        if self.plain_hostnames and "." not in name:
            return self.system
        for suffix in self.system_suffixes:
            if name == suffix or name.endswith("." + suffix):
                return self.system
        return self.default

    async def resolve_ipv4(self, domain: str) -> list[str]:
        return await self._pick(domain).resolve_ipv4(domain)

    async def resolve_ipv6(self, domain: str) -> list[str]:
        return await self._pick(domain).resolve_ipv6(domain)


class AsyncProxyHandler:
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        server: "AsyncProxyServer",
    ):
        self.reader = reader
        self.writer = writer
        self.server = server

        peer_addr = writer.get_extra_info("peername")
        if peer_addr is None:
            self.log_tag = "<unknown>"
        elif len(peer_addr) == 2:
            self.log_tag = "%s:%s" % peer_addr
        elif len(peer_addr) == 4:
            self.log_tag = "[%s]:%s" % peer_addr[:2]
        else:
            self.log_tag = "[%s]" % (peer_addr,)

    async def tcp_forward(self, connection: Connection) -> None:
        s_reader, s_writer = connection
        configure_tcp_socket(s_writer)
        loop = asyncio.get_running_loop()
        activity = _ActivityTracker(loop.time())
        idle = self.server.idle_timeout

        t_in = asyncio.create_task(
            forwarder_loop(
                s_reader,
                self.writer,
                self.server.traffic_stats.add_inbound,
                idle_timeout=idle,
                activity=activity,
                external_idle=True,
            )
        )
        t_out = asyncio.create_task(
            forwarder_loop(
                self.reader,
                s_writer,
                self.server.traffic_stats.add_outbound,
                idle_timeout=idle,
                activity=activity,
                external_idle=True,
            )
        )
        timer_handle: asyncio.TimerHandle | None = None

        if idle and idle > 0:
            idle_sec = float(idle)

            def _check_idle() -> None:
                nonlocal timer_handle
                timer_handle = None
                if t_in.done() and t_out.done():
                    return
                remaining = idle_sec - (loop.time() - activity.last)
                if remaining > 0.001:
                    timer_handle = loop.call_later(remaining, _check_idle)
                    return
                for t in (t_in, t_out):
                    if not t.done():
                        t.cancel()
                for w in (s_writer, self.writer):
                    if not w.is_closing():
                        try:
                            w.close()
                        except Exception:
                            pass

            timer_handle = loop.call_later(idle_sec, _check_idle)

        try:
            await asyncio.gather(t_in, t_out, return_exceptions=True)
        finally:
            if timer_handle is not None:
                timer_handle.cancel()
            for t in (t_in, t_out):
                if not t.done():
                    t.cancel()
            await asyncio.gather(t_in, t_out, return_exceptions=True)
            await safe_close_writer(s_writer)
            await safe_close_writer(self.writer)

    async def handle(self) -> None:
        pass


class AsyncProxyServer:
    def __init__(
        self,
        handler_class: Type[AsyncProxyHandler],
        listen_hosts: str | Sequence[str] = ("::", "0.0.0.0"),
        listen_port: int = 9876,
        traffic_stats: status.TrafficStats | None = None,
        resolver=None,
        connect_host_ipv4: str | None = None,
        connect_host_ipv6: str | None = None,
        system_dns_suffixes: Sequence[str] = (),
        plain_hostnames_via_system_dns: bool = False,
        idle_timeout: float | None = DEFAULT_IDLE_TIMEOUT,
        peer_filter: Callable[[str], bool] | None = None,
    ):
        self.handler_class = handler_class
        self.listen_hosts = listen_hosts
        self.listen_port = listen_port
        self.traffic_stats = traffic_stats or status.SimpleTrafficStats()
        self.idle_timeout = idle_timeout
        self.peer_filter = peer_filter
        self._server: asyncio.AbstractServer | None = None
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._active_tasks: set[asyncio.Task[None]] = set()
        self._inflight_dns: dict[tuple[int, str, str], asyncio.Task[list[str]]] = {}
        self._routing_gen: int = 0
        self.pinned_mode: bool = False
        self.resolver: DefaultAddressResolver | CustomSourceAddressResolver | SplitAddressResolver = DefaultAddressResolver()
        self.connect_host_ipv4: str | None = None
        self.connect_host_ipv6: str | None = None
        self.configure_routing(
            connect_host_ipv4=connect_host_ipv4,
            connect_host_ipv6=connect_host_ipv6,
            resolver=resolver,
            system_dns_suffixes=system_dns_suffixes,
            plain_hostnames_via_system_dns=plain_hostnames_via_system_dns,
        )

    def configure_routing(
        self,
        *,
        connect_host_ipv4: str | None,
        connect_host_ipv6: str | None,
        resolver=None,
        system_dns_suffixes: Sequence[str] = (),
        plain_hostnames_via_system_dns: bool = False,
        pinned_mode: bool = False,
    ) -> None:
        """Update outgoing source addresses and DNS resolver live without restarting."""
        self.pinned_mode = pinned_mode
        self.connect_host_ipv4 = connect_host_ipv4
        self.connect_host_ipv6 = connect_host_ipv6
        if resolver:
            try:
                base_resolver: DefaultAddressResolver | CustomSourceAddressResolver = (
                    CustomSourceAddressResolver(resolver, connect_host_ipv4, connect_host_ipv6)
                )
            except Exception as e:
                logger.warning("Custom DNS resolver unavailable (%s); using system DNS", e)
                base_resolver = DefaultAddressResolver()
            if system_dns_suffixes or plain_hostnames_via_system_dns:
                self.resolver = SplitAddressResolver(
                    base_resolver, system_dns_suffixes, plain_hostnames_via_system_dns
                )
            else:
                self.resolver = base_resolver
        else:
            self.resolver = DefaultAddressResolver()
        self._routing_gen += 1

    async def start(self) -> asyncio.AbstractServer:
        """Bind and start accepting connections immediately (raises OSError on bind failure)."""
        server = await asyncio.start_server(
            self.client_connected,
            host=self.listen_hosts,
            port=self.listen_port,
            reuse_address=True,
        )
        self._server = server
        return server

    async def stop(self, *, close_clients: bool = True, timeout: float = 2.0) -> None:
        server = self._server
        self._server = None
        cancelled_tasks: list[asyncio.Task[None]] = []
        if close_clients:
            cur = asyncio.current_task()
            for t in list(self._active_tasks):
                if t is not cur and not t.done():
                    t.cancel()
                    cancelled_tasks.append(t)
            for w in list(self._active_writers):
                try:
                    w.close()
                except Exception:
                    pass
        if server is not None:
            server.close()
            if close_clients and hasattr(server, "close_clients"):
                server.close_clients()
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=timeout)
            except (asyncio.TimeoutError, OSError):
                if close_clients and hasattr(server, "abort_clients"):
                    server.abort_clients()
        if cancelled_tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*cancelled_tasks, return_exceptions=True),
                    timeout=min(timeout, 1.0),
                )
            except asyncio.TimeoutError:
                pass

    async def restart(self) -> asyncio.AbstractServer:
        """Rebind the listening socket without blocking on existing active clients."""
        old = self._server
        self._server = None
        if old is not None:
            # Closing the listening server releases the listening socket immediately
            # without waiting on already-established client connections (Python 3.12+
            # wait_closed() blocks until all active handlers exit).
            old.close()
        return await self.start()

    async def run(self) -> None:
        server = self._server or await self.start()
        async with server:
            await server.serve_forever()

    async def client_connected(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if self.peer_filter is not None:
            peer = writer.get_extra_info("peername")
            peer_ip = peer[0] if peer else ""
            if not peer_ip or not self.peer_filter(peer_ip):
                logger.warning("Rejected connection from non-local peer %s", peer_ip or "<unknown>")
                await safe_close_writer(writer)
                return

        configure_tcp_socket(writer)
        handler = self.handler_class(reader, writer, server=self)
        task = asyncio.current_task()
        if task is not None:
            self._active_tasks.add(task)
        self._active_writers.add(writer)
        self.traffic_stats.add_connection()
        try:
            await handler.handle()
        finally:
            if task is not None:
                self._active_tasks.discard(task)
            self._active_writers.discard(writer)
            self.traffic_stats.remove_connection()
            await safe_close_writer(writer)

    async def ipv4_connect(self, address: SocketAddress) -> Connection:
        if self.pinned_mode and self.connect_host_ipv4 is None:
            raise OSError("Pinned routing active but no IPv4 cellular or VPN source is available")
        local_addr = (
            (self.connect_host_ipv4, 0) if self.connect_host_ipv4 is not None else None
        )
        return await asyncio.wait_for(
            asyncio.open_connection(
                address[0], address[1], local_addr=local_addr, family=socket.AF_INET
            ),
            timeout=CONNECT_TIMEOUT,
        )

    async def ipv6_connect(self, address: SocketAddress) -> Connection:
        if self.pinned_mode and self.connect_host_ipv6 is None:
            raise OSError("Pinned routing active but no IPv6 cellular or VPN source is available")
        local_addr = (
            (self.connect_host_ipv6, 0) if self.connect_host_ipv6 is not None else None
        )
        return await asyncio.wait_for(
            asyncio.open_connection(
                address[0], address[1], local_addr=local_addr, family=socket.AF_INET6
            ),
            timeout=CONNECT_TIMEOUT,
        )

    async def tcp_connect(
        self, address_type: int, address: SocketAddress
    ) -> Connection:
        if self.pinned_mode and self.connect_host_ipv4 is None and self.connect_host_ipv6 is None:
            raise OSError("Pinned routing active but no cellular or VPN interface is available")
        resolved = await self.resolve_address(address_type, address)

        if resolved.ipv4 is not None and resolved.ipv6 is not None:
            from asyncio.staggered import staggered_race

            ipv6_addr = resolved.ipv6
            ipv4_addr = resolved.ipv4
            result, _, exceptions = await staggered_race(
                [
                    lambda: self.ipv6_connect(ipv6_addr),
                    lambda: self.ipv4_connect(ipv4_addr),
                ],
                delay=HAPPY_EYEBALLS_DELAY,
            )
            if not result:
                raise exceptions[0]
            return result
        elif resolved.ipv4 is not None:
            return await self.ipv4_connect(resolved.ipv4)
        elif resolved.ipv6 is not None:
            return await self.ipv6_connect(resolved.ipv6)
        else:
            raise OSError("Host %s could not be resolved" % (address,))

    async def _resolve_family(self, family: str, domain: str) -> list[str]:
        """Deduplicate simultaneous in-flight DNS lookups for the same hostname & family."""
        key = (self._routing_gen, family, domain.lower())
        task = self._inflight_dns.get(key)
        if task is None:
            resolver = self.resolver
            coro = (
                resolver.resolve_ipv4(domain)
                if family == "A"
                else resolver.resolve_ipv6(domain)
            )
            task = asyncio.create_task(coro)
            self._inflight_dns[key] = task

            def _cleanup(done_task: asyncio.Task[list[str]], k=key) -> None:
                if self._inflight_dns.get(k) is done_task:
                    self._inflight_dns.pop(k, None)
                if not done_task.cancelled():
                    done_task.exception()

            task.add_done_callback(_cleanup)
        return await asyncio.shield(task)

    async def _resolve_domain(self, address: SocketAddress) -> GenericAddress:
        domain, port = address

        result = GenericAddress()
        af = af_by_address(domain)
        if af == socket.AF_INET:
            result.ipv4 = address
            return result
        elif af == socket.AF_INET6:
            result.ipv6 = address
            return result

        want_v4 = not (self.connect_host_ipv4 is None and self.connect_host_ipv6 is not None)
        want_v6 = not (self.connect_host_ipv4 is not None and self.connect_host_ipv6 is None)

        if want_v4 and want_v6:
            ipv4, ipv6 = await asyncio.gather(
                self._resolve_family("A", domain),
                self._resolve_family("AAAA", domain),
                return_exceptions=True,
            )
            if not isinstance(ipv4, BaseException) and ipv4:
                result.ipv4 = (ipv4[0] if len(ipv4) == 1 else _choose_addr(ipv4), port)
            if not isinstance(ipv6, BaseException) and ipv6:
                result.ipv6 = (ipv6[0] if len(ipv6) == 1 else _choose_addr(ipv6), port)
        elif want_v4:
            try:
                ipv4 = await self._resolve_family("A", domain)
                if ipv4:
                    result.ipv4 = (ipv4[0] if len(ipv4) == 1 else _choose_addr(ipv4), port)
            except Exception:
                pass
        elif want_v6:
            try:
                ipv6 = await self._resolve_family("AAAA", domain)
                if ipv6:
                    result.ipv6 = (ipv6[0] if len(ipv6) == 1 else _choose_addr(ipv6), port)
            except Exception:
                pass
        return result

    async def resolve_address(
        self, address_type: int, address: SocketAddress
    ) -> GenericAddress:
        if address_type == Socks5AddressType.IPV4:
            result = GenericAddress(ipv4=address)
        elif address_type == Socks5AddressType.DOMAIN:
            result = await self._resolve_domain(address)
        elif address_type == Socks5AddressType.IPV6:
            result = GenericAddress(ipv6=address)
        else:
            result = GenericAddress()

        if self.connect_host_ipv4 is None and self.connect_host_ipv6 is not None:
            result.ipv4 = None
        elif self.connect_host_ipv4 is not None and self.connect_host_ipv6 is None:
            result.ipv6 = None

        return result
