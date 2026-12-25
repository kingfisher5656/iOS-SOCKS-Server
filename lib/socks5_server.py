#!python3
# Asynchronous SOCKS5 proxy server with multi-homing support.
# Asyncified from https://github.com/rushter/socks5/blob/master/server.py by @nneonneo
# IPv6 support by @philrosenthal

import asyncio
import logging
import socket
import struct
from enum import IntEnum
from typing import Any, Callable

from . import status
from .proxy_server import (
    AsyncProxyHandler,
    AsyncProxyServer,
    SocketAddress,
    Socks5AddressType,
    safe_close_writer,
)

logger = logging.getLogger("socks5")


SOCKS_VERSION = 5
HANDSHAKE_TIMEOUT = 30.0
MAX_UDP_MAP_ENTRIES = 4096

_UDP_HDR_STRUCT = struct.Struct("!HBB")
_UDP_IPV4_STRUCT = struct.Struct("!4sH")
_UDP_IPV6_STRUCT = struct.Struct("!16sH")
_PORT_STRUCT = struct.Struct("!H")
_UDP_REPLY_PREFIX = b"\x00\x00\x00"


class Socks5Status(IntEnum):
    SUCCEEDED = 0  # succeeded
    ERROR = 1  # general SOCKS server failure
    EPERM = 2  # connection not allowed by ruleset
    ENETDOWN = 3  # Network unreachable
    EHOSTUNREACH = 4  # Host unreachable
    ECONNREFUSED = 5  # Connection refused
    ETIMEDOUT = 6  # TTL expired
    ENOTSUP = 7  # Command not supported
    EAFNOSUPPORT = 8  # Address type not supported


def encode_address(sockaddr: SocketAddress | None = None) -> bytes:
    # encode sockaddr as SOCKS5 address
    if sockaddr is None:
        return struct.pack("!BIH", Socks5AddressType.IPV4, 0, 0)

    address, port = sockaddr
    try:
        addrbytes = socket.inet_pton(socket.AF_INET, address)
        return struct.pack("!B4sH", Socks5AddressType.IPV4, addrbytes, port)
    except OSError:
        addrbytes = socket.inet_pton(socket.AF_INET6, address)
        return struct.pack("!B16sH", Socks5AddressType.IPV6, addrbytes, port)


def has_route(address: SocketAddress) -> bool:
    """Whether the phone has a route to `address`. Connecting a UDP socket only does
    the route lookup; no packet is sent."""
    family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(address)
            return True
        except OSError:
            return False


class UdpForwarderProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        callback: Callable[[asyncio.DatagramTransport, bytes, SocketAddress], None],
    ):
        self.callback = callback

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: SocketAddress) -> None:
        self.callback(self.transport, data, addr[:2])


class UdpForwarder:
    def __init__(self, log_tag: str, server: "AsyncProxyServer", local_address: str):
        self.log_tag = log_tag + " [udp]"
        self.server = server
        self.local_address = local_address
        self.client_conn: asyncio.DatagramTransport | None = None
        self.server_conn_ipv4: asyncio.DatagramTransport | None = None
        self.server_conn_ipv6: asyncio.DatagramTransport | None = None
        # Maps (upstream_transport, remote_addr) -> (client_addr, encoded_socks_udp_header)
        self.connections: dict[
            tuple[asyncio.DatagramTransport, SocketAddress], tuple[SocketAddress, bytes]
        ] = {}
        self._dns_tasks: set[asyncio.Task[None]] = set()
        self._closed = False

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self.client_conn, _ = await loop.create_datagram_endpoint(
            lambda: UdpForwarderProtocol(self.on_client_datagram_sync),
            local_addr=(self.local_address, 0),
        )

        connect_host_ipv4 = self.server.connect_host_ipv4
        connect_host_ipv6 = self.server.connect_host_ipv6
        if self.server.pinned_mode and connect_host_ipv4 is None and connect_host_ipv6 is None:
            self.close()
            raise OSError("Pinned routing active but no cellular or VPN interface is available")
        unpinned = connect_host_ipv4 is None and connect_host_ipv6 is None

        if unpinned:
            connect_host_ipv4 = "0.0.0.0"
            connect_host_ipv6 = "::"

        if connect_host_ipv4 is not None:
            try:
                self.server_conn_ipv4, _ = await loop.create_datagram_endpoint(
                    lambda: UdpForwarderProtocol(self.on_server_datagram_sync),
                    local_addr=(connect_host_ipv4, 0),
                )
            except BaseException:
                self.close()
                raise

        if connect_host_ipv6 is not None:
            try:
                self.server_conn_ipv6, _ = await loop.create_datagram_endpoint(
                    lambda: UdpForwarderProtocol(self.on_server_datagram_sync),
                    local_addr=(connect_host_ipv6, 0),
                )
            except OSError as e:
                if unpinned and self.server_conn_ipv4 is not None:
                    logger.debug("%s: IPv6 UDP unavailable (%s); using IPv4", self.log_tag, e)
                else:
                    self.close()
                    raise
            except BaseException:
                self.close()
                raise

    def _remember_peer(
        self,
        transport: asyncio.DatagramTransport,
        remote_addr: SocketAddress,
        client_addr: SocketAddress,
    ) -> None:
        key = (transport, remote_addr)
        existing = self.connections.get(key)
        if existing is not None:
            if existing[0] != client_addr:
                self.connections[key] = (client_addr, existing[1])
            return
        if len(self.connections) >= MAX_UDP_MAP_ENTRIES:
            # Drop the oldest entry to bound memory on long-lived UDP associations.
            oldest = next(iter(self.connections))
            self.connections.pop(oldest, None)
        header = _UDP_REPLY_PREFIX + encode_address(remote_addr)
        self.connections[key] = (client_addr, header)

    def _parse_udp_packet(self, data: bytes) -> tuple[int, SocketAddress, bytes]:
        if len(data) < 4:
            raise EOFError("truncated UDP header")
        _, frag, address_type = _UDP_HDR_STRUCT.unpack_from(data, 0)
        if frag != 0:
            raise ValueError("UDP fragmentation is not supported")
        if address_type == Socks5AddressType.IPV4:
            if len(data) < 10:
                raise EOFError("truncated IPv4 UDP header")
            raw_ip, port = _UDP_IPV4_STRUCT.unpack_from(data, 4)
            return address_type, (socket.inet_ntop(socket.AF_INET, raw_ip), port), data[10:]
        if address_type == Socks5AddressType.IPV6:
            if len(data) < 22:
                raise EOFError("truncated IPv6 UDP header")
            raw_ip, port = _UDP_IPV6_STRUCT.unpack_from(data, 4)
            return address_type, (socket.inet_ntop(socket.AF_INET6, raw_ip), port), data[22:]
        if address_type == Socks5AddressType.DOMAIN:
            if len(data) < 5:
                raise EOFError("truncated domain UDP header")
            dlen = data[4]
            end = 5 + dlen
            if len(data) < end + 2:
                raise EOFError("truncated domain UDP header")
            domain = data[5:end].decode("utf-8", "replace")
            (port,) = _PORT_STRUCT.unpack_from(data, end)
            return address_type, (domain, port), data[end + 2 :]
        raise ValueError("Address type is not supported")

    def on_client_datagram_sync(
        self,
        transport: asyncio.DatagramTransport,
        data: bytes,
        client_addr: SocketAddress,
    ) -> None:
        if self._closed:
            return
        try:
            address_type, address, payload = self._parse_udp_packet(data)
            self.server.traffic_stats.add_outbound(len(payload))

            # Zero-task synchronous fast path for literal IPv4 / IPv6 datagrams (QUIC, gaming, etc.)
            if address_type == Socks5AddressType.IPV4:
                if self.server.connect_host_ipv4 is None and self.server.connect_host_ipv6 is not None:
                    logger.info("%s: unable to send UDP packet to %s", self.log_tag, address)
                    return
                if self.server_conn_ipv4 and not self.server_conn_ipv4.is_closing():
                    self._remember_peer(self.server_conn_ipv4, address, client_addr)
                    self.server_conn_ipv4.sendto(payload, address)
                else:
                    logger.info("%s: unable to send UDP packet to %s", self.log_tag, address)
                return

            if address_type == Socks5AddressType.IPV6:
                if self.server.connect_host_ipv4 is not None and self.server.connect_host_ipv6 is None:
                    logger.info("%s: unable to send UDP packet to %s", self.log_tag, address)
                    return
                if self.server_conn_ipv6 and not self.server_conn_ipv6.is_closing():
                    self._remember_peer(self.server_conn_ipv6, address, client_addr)
                    self.server_conn_ipv6.sendto(payload, address)
                else:
                    logger.info("%s: unable to send UDP packet to %s", self.log_tag, address)
                return

            # Domain destination: resolve asynchronously, tracked so close() cancels pending lookups.
            task = asyncio.get_running_loop().create_task(
                self._send_domain_datagram(address, payload, client_addr)
            )
            self._dns_tasks.add(task)
            task.add_done_callback(self._dns_tasks.discard)
        except Exception as e:
            logger.info("%s: malformed udp packet: %s", self.log_tag, e)

    async def _send_domain_datagram(
        self,
        address: SocketAddress,
        payload: bytes,
        client_addr: SocketAddress,
    ) -> None:
        try:
            resolved = await self.server.resolve_address(Socks5AddressType.DOMAIN, address)
            if self._closed:
                return
            if (
                resolved.ipv6
                and resolved.ipv4
                and self.server_conn_ipv4
                and not has_route(resolved.ipv6)
            ):
                # No IPv6 route (e.g. an IPv4-only cellular network): use IPv4
                resolved.ipv6 = None
            if (
                resolved.ipv6
                and self.server_conn_ipv6
                and not self.server_conn_ipv6.is_closing()
            ):
                self._remember_peer(self.server_conn_ipv6, resolved.ipv6, client_addr)
                self.server_conn_ipv6.sendto(payload, resolved.ipv6)
            elif (
                resolved.ipv4
                and self.server_conn_ipv4
                and not self.server_conn_ipv4.is_closing()
            ):
                self._remember_peer(self.server_conn_ipv4, resolved.ipv4, client_addr)
                self.server_conn_ipv4.sendto(payload, resolved.ipv4)
            else:
                logger.info(
                    "%s: unable to send UDP packet to %s", self.log_tag, address
                )
        except asyncio.CancelledError:
            return
        except Exception as e:
            logger.info("%s: malformed udp packet: %s", self.log_tag, e)

    async def on_client_datagram(
        self,
        transport: asyncio.DatagramTransport,
        data: bytes,
        client_addr: SocketAddress,
    ) -> None:
        self.on_client_datagram_sync(transport, data, client_addr)

    def on_server_datagram_sync(
        self, transport: asyncio.DatagramTransport, data: bytes, addr: SocketAddress
    ) -> None:
        if self._closed or self.client_conn is None or self.client_conn.is_closing():
            return
        self.server.traffic_stats.add_inbound(len(data))

        entry = self.connections.get((transport, addr))
        if entry is None:
            logger.warning(
                "%s: got packet from unknown sender %s:%s",
                self.log_tag,
                addr[0],
                addr[1],
            )
            return

        client_addr, header = entry
        self.client_conn.sendto(header + data, client_addr)

    async def on_server_datagram(
        self, transport: asyncio.DatagramTransport, data: bytes, addr: SocketAddress
    ) -> None:
        self.on_server_datagram_sync(transport, data, addr)

    def close(self) -> None:
        self._closed = True
        for task in list(self._dns_tasks):
            if not task.done():
                task.cancel()
        self._dns_tasks.clear()
        self.connections.clear()
        if self.client_conn:
            self.client_conn.close()
        if self.server_conn_ipv4:
            self.server_conn_ipv4.close()
        if self.server_conn_ipv6:
            self.server_conn_ipv6.close()


class AsyncSocks5Handler(AsyncProxyHandler):
    def send_reply(
        self, status: Socks5Status, bindaddr: tuple[str, int] | None = None
    ) -> None:
        reply = struct.pack("!BBB", SOCKS_VERSION, status, 0)
        reply += encode_address(bindaddr)
        self.writer.write(reply)

    async def readstruct(self, fmt: str) -> tuple[Any, ...]:
        data = await asyncio.wait_for(
            self.reader.readexactly(struct.calcsize(fmt)),
            timeout=HANDSHAKE_TIMEOUT,
        )
        return struct.unpack(fmt, data)

    async def _handle(self) -> None:
        # receive client's auth methods
        version, nmethods = await self.readstruct("!BB")
        if version != SOCKS_VERSION:
            raise ValueError(
                "Invalid version %r (not configured as unencrypted SOCKS proxy?)"
                % chr(version)
            )

        # get available methods
        methods = await asyncio.wait_for(
            self.reader.readexactly(nmethods), timeout=HANDSHAKE_TIMEOUT
        )

        # accept only NONE auth
        if 0 not in methods:
            # no acceptable methods - fail with method 255
            self.writer.write(struct.pack("!BB", SOCKS_VERSION, 0xFF))
            await self.writer.drain()
            raise ValueError("Unsupported auth methods %s" % str(methods))

        # send welcome with auth method 0=NONE
        self.writer.write(struct.pack("!BB", SOCKS_VERSION, 0))
        await self.writer.drain()
        version, cmd, _, address_type = await self.readstruct("!BBBB")
        if version != SOCKS_VERSION:
            raise ValueError("Invalid version %r after auth" % chr(version))

        address = await self.read_addrport(address_type)
        if address is None:
            self.send_reply(Socks5Status.EAFNOSUPPORT)
            await self.writer.drain()
            raise ValueError("Unsupported address type %d" % address_type)

        # reply
        if cmd == 1:  # CONNECT
            await self.handle_connect(address_type, address)
        elif cmd == 3:  # UDP ASSOCIATE
            # ignore the request host: the client might not actually know
            # its own address
            client_address = self.writer.get_extra_info("peername")
            if client_address:
                address = (client_address[0], address[1])
            await self.handle_udp(address)
        else:
            self.send_reply(Socks5Status.ENOTSUP)
            await self.writer.drain()
            raise ValueError("Command %d unsupported" % cmd)

    async def handle(self) -> None:
        try:
            await self._handle()
        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            pass
        except Exception as e:
            logger.error("%s: %s: %s", self.log_tag, type(e).__name__, e)
        finally:
            await safe_close_writer(self.writer)

    async def read_addrport(self, address_type: int) -> SocketAddress | None:
        if address_type == Socks5AddressType.IPV4:
            ip = await asyncio.wait_for(
                self.reader.readexactly(4), timeout=HANDSHAKE_TIMEOUT
            )
            address = socket.inet_ntop(socket.AF_INET, ip)
        elif address_type == Socks5AddressType.DOMAIN:
            domain_length = ord(
                await asyncio.wait_for(
                    self.reader.readexactly(1), timeout=HANDSHAKE_TIMEOUT
                )
            )
            address = (
                await asyncio.wait_for(
                    self.reader.readexactly(domain_length), timeout=HANDSHAKE_TIMEOUT
                )
            ).decode("utf-8", "replace")
        elif address_type == Socks5AddressType.IPV6:
            ip = await asyncio.wait_for(
                self.reader.readexactly(16), timeout=HANDSHAKE_TIMEOUT
            )
            address = socket.inet_ntop(socket.AF_INET6, ip)
        else:
            return None

        (port,) = await self.readstruct("!H")
        return address, port

    async def handle_connect(self, address_type: int, address: SocketAddress) -> None:
        try:
            connection = await self.server.tcp_connect(address_type, address)
        except Exception as e:
            self.send_reply(Socks5Status.EHOSTUNREACH)
            try:
                await self.writer.drain()
            except OSError:
                pass
            raise e

        try:
            self.send_reply(Socks5Status.SUCCEEDED)
            await self.writer.drain()
            await self.tcp_forward(connection)
        finally:
            await safe_close_writer(connection[1])

    async def handle_udp(self, client_address: SocketAddress) -> None:
        csock_addr = self.writer.get_extra_info("sockname")[0]

        # TODO: restrict incoming packets to client address
        try:
            udp_forwarder = UdpForwarder(self.log_tag, self.server, csock_addr)
            await udp_forwarder.start()
        except Exception as e:
            self.send_reply(Socks5Status.ERROR)
            try:
                await self.writer.drain()
            except OSError:
                pass
            raise e

        assert udp_forwarder.client_conn is not None
        csock_port = udp_forwarder.client_conn.get_extra_info("sockname")[1]

        try:
            self.send_reply(Socks5Status.SUCCEEDED, (csock_addr, csock_port))
            await self.writer.drain()
            while True:
                chunk = await self.reader.read(4096)
                if not chunk:
                    break
        finally:
            udp_forwarder.close()


if __name__ == "__main__":
    # Testing purposes only
    stats = status.StatusMonitor("SOCKS5 Server", interval=1)
    logging.getLogger().addHandler(stats)

    async def main() -> None:
        server = AsyncProxyServer(AsyncSocks5Handler, traffic_stats=stats)
        await server.start()
        asyncio.create_task(server.run())
        await stats.render_forever()

    asyncio.run(main())
