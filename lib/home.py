"""Generate a 1-tap iOS Home Screen Web Clip (.mobileconfig) for a-Shell.

Follows BariStore's `home.py`: builds an `application/x-apple-aspen-config`
profile with `com.apple.webClip.managed` whose URL is `ashellplus://socks5-gui`
(or `ashellmini://socks5-gui` in a-Shell mini), FullScreen=True so tapping the
Home Screen icon opens a-Shell directly without a Safari confirmation prompt.
"""

import functools
import plistlib
import struct
import urllib.parse
import uuid
import zlib

from . import ashell

PROFILE_MIME = "application/x-apple-aspen-config"
PROFILE_ID = "io.github.kingfisher5656.iossocks.home"
ICON_SIZE = 180


def launch_url(command: str = "socks5-gui") -> str:
    scheme = ashell.url_scheme()
    encoded = "%20".join(urllib.parse.quote(part, safe="") for part in command.split())
    return "%s://%s" % (scheme, encoded)


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack("!I", len(payload)) + tag + payload + struct.pack("!I", crc)


@functools.lru_cache(maxsize=1)
def icon_png() -> bytes:
    """Generate a clean 180x180 RGB PNG icon (navy gradient with crisp proxy glyph)."""
    size = ICON_SIZE
    rows = bytearray()
    cx, cy = size / 2.0, size / 2.0

    # Two opposing arrows + center node representing a fast tether tunnel
    for y in range(size):
        rows.append(0)  # PNG filter type 0 (None)
        t = y / (size - 1)
        bg_r = int(18 + 16 * t)
        bg_g = int(45 + 32 * t)
        bg_b = int(124 + 44 * t)
        for x in range(size):
            r, g, b = bg_r, bg_g, bg_b
            # Subtle inner circle glow
            dx, dy = x - cx, y - cy
            dist2 = dx * dx + dy * dy
            if dist2 <= 62 * 62:
                # Outer ring
                if 50 * 50 <= dist2 <= 58 * 58:
                    r, g, b = 255, 255, 255
                # Center lightning / relay bolt in 24-unit coordinate system
                nx = (x - cx) / 3.4 + 12.0
                ny = (y - cy) / 3.4 + 12.0
                # Simple polygon check for a bold bolt
                if _in_bolt(nx, ny):
                    r, g, b = 255, 255, 255
            rows.extend((r, g, b))

    ihdr = struct.pack("!IIBBBBB", size, size, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(rows), 9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


_BOLT = ((13.5, 2.5), (4.0, 13.5), (11.2, 13.5), (10.2, 21.5), (20.0, 10.5), (12.8, 10.5))
_BOLT_EDGES = list(zip(_BOLT, _BOLT[1:] + _BOLT[:1]))


def _in_bolt(x: float, y: float) -> bool:
    inside = False
    for (x1, y1), (x2, y2) in _BOLT_EDGES:
        if (y1 > y) != (y2 > y) and x < x1 + (y - y1) * (x2 - x1) / (y2 - y1):
            inside = not inside
    return inside


def build_profile(label: str = "SOCKS5 Proxy", command: str = "socks5-gui") -> bytes:
    """Return Apple Configuration Profile (.mobileconfig) bytes."""
    ident = PROFILE_ID
    clip = {
        "PayloadType": "com.apple.webClip.managed",
        "PayloadVersion": 1,
        "PayloadIdentifier": ident + ".clip",
        "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_URL, ident + ".clip")),
        "PayloadDisplayName": label,
        "Label": label,
        "URL": launch_url(command),
        "IsRemovable": True,
        "Precomposed": True,
        "FullScreen": True,
        "IgnoreManifestScope": True,
        "Icon": icon_png(),
    }
    profile = {
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": ident,
        "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_URL, ident)),
        "PayloadDisplayName": "%s on Home Screen" % label,
        "PayloadOrganization": "iOS-SOCKS-Server",
        "PayloadContent": [clip],
    }
    return plistlib.dumps(profile)
