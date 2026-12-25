# adapted from https://stackoverflow.com/a/30495952/1204143
import collections
import ctypes
import socket
from ctypes import (
    CDLL,
    POINTER,
    Structure,
    addressof,
    byref,
    c_char,
    c_char_p,
    c_int,
    c_ubyte,
    c_uint,
    c_ushort,
    c_void_p,
    cast,
    memmove,
    memset,
    sizeof,
)

IFF_UP = 0x1
IFF_LOOPBACK = 0x8
IFF_RUNNING = 0x40


def copy_zerofill(dstobj, srcptr, srclen):
    dstlen = sizeof(dstobj)
    memset(addressof(dstobj), 0, dstlen)
    memmove(addressof(dstobj), srcptr, min(dstlen, srclen))
    return dstobj


def get_sockaddr(sockaddr_p):
    if not sockaddr_p:
        return None
    sa_len, sa_family = cast(sockaddr_p, POINTER(c_ubyte * 2)).contents
    if sa_len == 0:
        return None
    if sa_family == socket.AF_INET:
        sin = copy_zerofill(SockaddrIn(), sockaddr_p, sa_len)
        return SocketAddress(sa_family, socket.inet_ntop(socket.AF_INET, bytes(sin.sin_addr)))
    elif sa_family == socket.AF_INET6:
        sin6 = copy_zerofill(SockaddrIn6(), sockaddr_p, sa_len)
        return SocketAddress(sa_family, socket.inet_ntop(socket.AF_INET6, bytes(sin6.sin6_addr)))
    else:
        sa_data = cast(sockaddr_p, POINTER(c_char * sa_len)).contents.raw
        return SocketAddress(sa_family, sa_data)


class SockaddrIn(Structure):
    _fields_ = [
        ("sin_len", c_ubyte),
        ("sin_family", c_ubyte),
        ("sin_port", c_ushort),
        ("sin_addr", c_ubyte * 4),
    ]


class SockaddrIn6(Structure):
    _fields_ = [
        ("sin6_len", c_ubyte),
        ("sin6_family", c_ubyte),
        ("sin6_port", c_ushort),
        ("sin6_flowinfo", c_uint),
        ("sin6_addr", c_ubyte * 16),
        ("sin6_scope_id", c_uint),
    ]


class Sockaddr(Structure):
    _fields_ = [("sa_len", c_ubyte), ("sa_family", c_ubyte), ("sa_data", c_char * 14)]


class Ifaddrs(Structure):
    pass


Ifaddrs._fields_ = [
    ("ifa_next", POINTER(Ifaddrs)),
    ("ifa_name", c_char_p),
    ("ifa_flags", c_uint),
    ("ifa_addr", POINTER(Sockaddr)),
    ("ifa_netmask", POINTER(Sockaddr)),
    ("ifa_dstaddr", POINTER(Sockaddr)),
    ("ifa_data", c_void_p),
]


def _load_libc():
    for candidate in ("/usr/lib/libSystem.B.dylib", "libSystem.dylib", None):
        try:
            lib = CDLL(candidate, use_errno=True)
            if hasattr(lib, "getifaddrs") and hasattr(lib, "freeifaddrs"):
                return lib
        except OSError:
            continue
    from ctypes.util import find_library

    found = find_library("System") or find_library("c")
    return CDLL(found, use_errno=True)


libc = _load_libc()
libc.getifaddrs.restype = c_int
libc.getifaddrs.argtypes = [POINTER(POINTER(Ifaddrs))]
libc.freeifaddrs.restype = None
libc.freeifaddrs.argtypes = [POINTER(Ifaddrs)]


SocketAddress = collections.namedtuple("SocketAddress", "family address")
Interface = collections.namedtuple("Interface", "name flags addr netmask dstaddr")


def get_interfaces():
    ifaddr_p = POINTER(Ifaddrs)()
    ctypes.set_errno(0)
    ret = libc.getifaddrs(byref(ifaddr_p))
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, "getifaddrs failed (errno=%d)" % err)

    interfaces = []
    head = ifaddr_p
    try:
        while ifaddr_p:
            ifaddr = ifaddr_p.contents
            name = ifaddr.ifa_name.decode("utf-8", "replace") if ifaddr.ifa_name else ""
            interfaces.append(
                Interface(
                    name,
                    ifaddr.ifa_flags,
                    get_sockaddr(ifaddr.ifa_addr),
                    get_sockaddr(ifaddr.ifa_netmask),
                    get_sockaddr(ifaddr.ifa_dstaddr),
                )
            )
            ifaddr_p = ifaddr.ifa_next
    finally:
        if head:
            libc.freeifaddrs(head)
    return interfaces


def get_active_ip_interfaces():
    """Fast path returning only IFF_UP IPv4/IPv6 interfaces without decoding dstaddr."""
    ifaddr_p = POINTER(Ifaddrs)()
    ctypes.set_errno(0)
    ret = libc.getifaddrs(byref(ifaddr_p))
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, "getifaddrs failed (errno=%d)" % err)

    interfaces = []
    head = ifaddr_p
    af_inet = socket.AF_INET
    af_inet6 = socket.AF_INET6
    try:
        while ifaddr_p:
            ifaddr = ifaddr_p.contents
            flags = ifaddr.ifa_flags
            addr_p = ifaddr.ifa_addr
            if (flags & IFF_UP) and addr_p:
                sa_len, sa_family = cast(addr_p, POINTER(c_ubyte * 2)).contents
                if sa_len and (sa_family == af_inet or sa_family == af_inet6):
                    name = ifaddr.ifa_name.decode("utf-8", "replace") if ifaddr.ifa_name else ""
                    addr = get_sockaddr(addr_p)
                    netmask = get_sockaddr(ifaddr.ifa_netmask) if sa_family == af_inet else None
                    interfaces.append(Interface(name, flags, addr, netmask, None))
            ifaddr_p = ifaddr.ifa_next
    finally:
        if head:
            libc.freeifaddrs(head)
    return interfaces


if __name__ == "__main__":
    for iface in get_interfaces():
        print(iface)
