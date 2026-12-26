"""One-click Clash Mi (Mihomo) cross-platform SOCKS5 client profile & landing page.

Verified directly against KaringX/clashmi source:
- Registered schemes across Android (`AndroidManifest.xml`), iOS/macOS
  (`Info.plist`), Linux (`clashmi.desktop`), and Windows: `clashmi://` & `clash://`.
- `lib/screens/scheme_handler.dart` (`_installConfig`) handles:
    clashmi://install-config?url=<encoded>&name=<encoded>&overwrite=false
  and opens `AddProfileByUrlScreen` prefilled with `url`, `remark`, and
  `kProfilePatchBuildinNoOverwrite` (`overwrite=false`).
- `lib/app/modules/clash_setting_manager.dart` (`defaultConfigNoOverwrite`):
  with `overwrite=false`, Clash Mi keeps its own platform-tuned `tun` settings
  (Android/iOS/macOS/Linux/Windows) while setting `DNS: null` so the profile's
  `dns` block (Fake-IP + remote resolution through the iPhone) is preserved
  without falling back to direct/public resolvers on offline tethering links.
- `lib/screens/profiles_board_screen.dart` passes built-in QR scanner results
  directly as `AddProfileByUrlScreen(url: qrcode)` (not `SchemeHandler`), so
  the in-app Clash Mi QR encodes the direct `/clash.yaml` URL and relies on the
  `profile-title` HTTP header (`lib/app/modules/profile_manager.dart`) to name
  the profile automatically.
"""

import ipaddress
import json
import re
from typing import Sequence

_URI_UNRESERVED = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)


def _pct_encode(value: str) -> str:
    return "".join(
        chr(b) if b in _URI_UNRESERVED else "%%%02X" % b
        for b in value.encode("utf-8")
    )

PROFILE_NAME = "iPhone-SOCKS5"
PROXY_NAME = "iPhone-SOCKS5"
GROUP_NAME = "Proxy"
AUTO_GROUP_NAME = "Auto"
LOOPBACK_ADDRESS = "10.7.0.1"
HEALTH_CHECK_URL = "http://cp.cloudflare.com/generate_204"


def _strip_brackets(host: str) -> str:
    h = host.strip()
    if h.startswith("[") and h.endswith("]"):
        return h[1:-1]
    return h


def _format_url_host(host: str) -> str:
    h = _strip_brackets(host)
    if ":" in h:
        return "[%s]" % h
    return h


def _clean_name(name: str) -> str:
    # Keep profile remarks short (Clash Mi kRemarkMaxLength = 32) and URL-safe.
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", (name or "").strip()).strip("-")
    return (safe or PROFILE_NAME)[:32]


def _clean_domain(domain: str) -> str | None:
    d = domain.strip().strip(".").lower()
    if not d or any(ch in d for ch in (",", "\r", "\n", " ", "\t", "#", "'", '"')):
        return None
    return d


def profile_url(host: str, wpad_port: int) -> str:
    """Direct HTTP URL serving the Mihomo/Clash Mi YAML profile."""
    return "http://%s:%d/clash.yaml" % (_format_url_host(host), wpad_port)


def setup_url(host: str, wpad_port: int) -> str:
    """Browser 1-click landing page URL served from the iPhone."""
    return "http://%s:%d/clash" % (_format_url_host(host), wpad_port)


def install_uri_for_url(
    url: str,
    name: str = PROFILE_NAME,
    *,
    overwrite: bool = False,
) -> str:
    """Build a `clashmi://install-config` deep link for an explicit profile URL."""
    return "clashmi://install-config?url=%s&name=%s&overwrite=%s" % (
        _pct_encode(url),
        _pct_encode(_clean_name(name)),
        "true" if overwrite else "false",
    )


def install_uri(
    host: str,
    wpad_port: int,
    name: str = PROFILE_NAME,
    *,
    overwrite: bool = False,
) -> str:
    """Build a `clashmi://install-config` deep link for 1-click import."""
    return install_uri_for_url(
        profile_url(host, wpad_port),
        name,
        overwrite=overwrite,
    )


def response_headers(name: str = PROFILE_NAME) -> list[tuple[str, str]]:
    """Extra HTTP headers for `/clash.yaml` so Clash Mi auto-names the profile."""
    safe = _clean_name(name)
    return [
        ("Content-Disposition", 'attachment; filename="%s.yaml"' % safe),
        ("profile-title", safe),
        ("profile-update-interval", "24"),
    ]


def render_yaml(
    host: str,
    socks_port: int,
    *,
    tailnet_dns_suffixes: Sequence[str] = ("ts.net", "beta.tailscale.net"),
    tailnet_routes: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network | str] = (),
) -> str:
    """Generate a self-contained Clash Mi / Mihomo YAML profile for this server."""
    raw_host = _strip_brackets(host)
    server_json = json.dumps(raw_host)

    # Bypass the iPhone proxy host itself to avoid routing loops.
    rules: list[str] = []
    try:
        ip_obj = ipaddress.ip_address(raw_host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if ip_obj.version == 4:
            rules.append("IP-CIDR,%s/32,DIRECT,no-resolve" % ip_obj)
        else:
            rules.append("IP-CIDR6,%s/128,DIRECT,no-resolve" % ip_obj)
    else:
        clean_host = _clean_domain(raw_host)
        if clean_host:
            rules.append("DOMAIN,%s,DIRECT" % clean_host)

    # Keep the iOS sideloading loopback address (BariStore / SideStore / StikDebug)
    # DIRECT even if a user configures a broad 10.0.0.0/8 Tailscale subnet route.
    if str(ip_obj) != LOOPBACK_ADDRESS:
        rules.append("IP-CIDR,%s/32,DIRECT,no-resolve" % LOOPBACK_ADDRESS)

    # Tailscale MagicDNS suffixes and configured subnet routes go through the iPhone
    # BEFORE the private LAN DIRECT rules (mirrors make_pac in socks5.py).
    for suffix in tailnet_dns_suffixes:
        cleaned = _clean_domain(suffix)
        if cleaned:
            rules.append("DOMAIN-SUFFIX,%s,%s" % (cleaned, GROUP_NAME))

    for route in tailnet_routes:
        if isinstance(route, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            net = route
        else:
            text = str(route).strip()
            if not text:
                continue
            try:
                net = ipaddress.ip_network(text, strict=False)
            except ValueError:
                continue
        kind = "IP-CIDR6" if net.version == 6 else "IP-CIDR"
        rules.append("%s,%s,%s,no-resolve" % (kind, net, GROUP_NAME))

    # Local/LAN bypass rules — all IP-CIDR rules use `no-resolve` so Mihomo never
    # stalls trying local DNS on carrier-restricted hotspot or offline shared Wi-Fi.
    rules.extend(
        [
            "DOMAIN,localhost,DIRECT",
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
            "MATCH,%s" % GROUP_NAME,
        ]
    )

    lines = [
        "# iOS-SOCKS-Server profile for Clash Mi (Mihomo)",
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "ipv6: true",
        "",
        "dns:",
        "  enable: true",
        "  ipv6: true",
        "  enhanced-mode: fake-ip",
        "  fake-ip-range: 198.18.0.1/16",
        "  use-hosts: true",
        "  use-system-hosts: true",
        "  proxy-server-nameserver:",
        "    - system",
        '    - "1.1.1.1"',
        '    - "8.8.8.8"',
        "  direct-nameserver:",
        "    - system",
        '    - "1.1.1.1"',
        '    - "8.8.8.8"',
        "  nameserver:",
        '    - "tcp://1.1.1.1#%s"' % GROUP_NAME,
        '    - "tcp://8.8.8.8#%s"' % GROUP_NAME,
        "  nameserver-policy:",
        '    "+.lan": system',
        '    "+.local": system',
        "  fake-ip-filter:",
        '    - "*.lan"',
        '    - "*.local"',
        '    - "localhost"',
        "",
        "tun:",
        "  enable: true",
        "  stack: gvisor",
        "  auto-route: true",
        "  auto-detect-interface: true",
        "  loopback-address:",
        "    - %s" % LOOPBACK_ADDRESS,
        "  dns-hijack:",
        '    - "any:53"',
        '    - "tcp://any:53"',
        "",
        "proxies:",
        "  - name: %s" % PROXY_NAME,
        "    type: socks5",
        "    server: %s" % server_json,
        "    port: %d" % int(socks_port),
        "    udp: true",
        "",
        "proxy-groups:",
        "  - name: %s" % GROUP_NAME,
        "    type: select",
        "    proxies:",
        "      - %s" % AUTO_GROUP_NAME,
        "      - %s" % PROXY_NAME,
        "      - DIRECT",
        "  - name: %s" % AUTO_GROUP_NAME,
        "    type: fallback",
        "    proxies:",
        "      - %s" % PROXY_NAME,
        "      - DIRECT",
        '    url: "%s"' % HEALTH_CHECK_URL,
        '    expected-status: "204"',
        "    interval: 20",
        "    timeout: 1500",
        "    max-failed-times: 1",
        "    lazy: true",
        "",
        "rules:",
    ]
    for rule in rules:
        lines.append("  - %s" % rule)
    return "\n".join(lines) + "\n"


def render_setup_page(
    host: str,
    socks_port: int,
    http_port: int,
    wpad_port: int,
) -> str:
    """Self-contained cross-platform 1-click Clash Mi setup page served on port 8088."""
    import html

    deep_link = install_uri(host, wpad_port)
    yaml_url = profile_url(host, wpad_port)
    pac = "http://%s:%d/wpad.dat" % (_format_url_host(host), wpad_port)
    http_addr = "%s:%d" % (_format_url_host(host), http_port)
    socks_addr = "%s:%d" % (_format_url_host(host), socks_port)

    e_deep = html.escape(deep_link, quote=True)
    e_yaml = html.escape(yaml_url, quote=True)
    e_pac = html.escape(pac, quote=True)
    e_http = html.escape(http_addr, quote=True)
    e_socks = html.escape(socks_addr, quote=True)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>iPhone SOCKS5</title>
<style>
:root {{
  --bg: #F2F2F7; --card: #FFFFFF; --text: #0B0D12; --muted: #6C6C73;
  --line: #DCDCE2; --btn: #15337F; --soft: #E7ECF8; --acc: #15337F;
  color-scheme: light dark;
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: #0C0C10; --card: #1B1B20; --text: #F4F4F7; --muted: #9A9AA3;
    --line: #2E2E35; --btn: #3456D4; --soft: #1D2649; --acc: #97AFFF;
  }}
}}
* {{ box-sizing: border-box; -webkit-tap-highlight-color: transparent; }}
body {{
  margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", "Roboto", system-ui, sans-serif;
  padding: 20px 16px 36px;
}}
main {{ max-width: 500px; margin: 0 auto; }}
h1 {{ margin: 4px 0 6px; font-size: 26px; font-weight: 750; letter-spacing: -0.02em; }}
.lead {{ margin: 0 0 18px; color: var(--muted); font-size: 14.5px; }}
.card {{ background: var(--card); border-radius: 14px; overflow: hidden; margin-bottom: 14px; }}
.hero {{ padding: 18px 16px; }}
a.cta {{
  display: block; width: 100%; text-align: center; text-decoration: none;
  background: var(--btn); color: #FFFFFF; font-weight: 700; font-size: 16px;
  padding: 14px 16px; border-radius: 12px;
}}
a.cta:active {{ opacity: 0.82; }}
.sub-actions {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 10px; }}
.sub-btn {{
  display: block; width: 100%; text-align: center; text-decoration: none; border: 0; cursor: pointer;
  background: var(--soft); color: var(--acc); font: inherit; font-size: 14px; font-weight: 600;
  padding: 11px 12px; border-radius: 10px;
}}
.row {{
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 12px 14px; position: relative;
}}
.row + .row::before {{
  content: ""; position: absolute; top: 0; left: 14px; right: 0; height: 0.5px; background: var(--line);
}}
.col {{ flex: 1; min-width: 0; }}
.lbl {{ font-weight: 600; font-size: 14px; }}
code {{
  display: block; margin-top: 2px; font: 13px/1.3 ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--acc); word-break: break-all; user-select: all;
}}
button.cp {{
  border: 0; background: var(--soft); color: var(--acc); font: inherit;
  font-size: 13.5px; font-weight: 600; padding: 7px 12px; border-radius: 9px; cursor: pointer; flex: none;
}}
.note {{ margin: 0 4px 8px; color: var(--muted); font-size: 13px; }}
.toast {{
  position: fixed; left: 50%; bottom: 24px; transform: translateX(-50%);
  background: #1C1C1E; color: #FFFFFF; padding: 9px 16px; border-radius: 999px;
  font-size: 13.5px; font-weight: 600; opacity: 0; pointer-events: none; transition: opacity 0.2s;
}}
.toast.show {{ opacity: 1; }}
</style>
</head>
<body>
<main>
  <h1>iOS SOCKS5 Tether</h1>
  <p class="lead">One-click profile install for <strong>Clash Mi</strong> on iOS, Android, macOS, Windows, and Linux.</p>

  <section class="card hero">
    <a class="cta" href="{e_deep}">Add to Clash Mi (1-Click)</a>
    <div class="sub-actions">
      <a class="sub-btn" href="/clash.yaml" download="iPhone-SOCKS5.yaml">Download .yaml</a>
      <button type="button" class="sub-btn" data-copy="{e_yaml}">Copy Profile URL</button>
    </div>
  </section>

  <section class="card">
    <div class="row">
      <div class="col"><div class="lbl">Clash Mi Profile URL</div><code>{e_yaml}</code></div>
      <button type="button" class="cp" data-copy="{e_yaml}">Copy</button>
    </div>
    <div class="row">
      <div class="col"><div class="lbl">SOCKS5 Proxy</div><code>{e_socks}</code></div>
      <button type="button" class="cp" data-copy="{e_socks}">Copy</button>
    </div>
    <div class="row">
      <div class="col"><div class="lbl">HTTP Proxy</div><code>{e_http}</code></div>
      <button type="button" class="cp" data-copy="{e_http}">Copy</button>
    </div>
    <div class="row">
      <div class="col"><div class="lbl">PAC URL</div><code>{e_pac}</code></div>
      <button type="button" class="cp" data-copy="{e_pac}">Copy</button>
    </div>
  </section>

  <p class="note">After clicking <strong>Add to Clash Mi</strong>, tap the save checkmark (<strong>&#10003;</strong>), select <strong>iPhone-SOCKS5</strong>, and press <strong>Connect</strong>. Routes through your iPhone whenever the proxy is reachable, falls back to direct internet when it is not, and includes built-in <code>10.7.0.1</code> loopback for iOS sideloading (BariStore / SideStore / StikDebug).</p>
  <p class="note">On Windows, run Clash Mi as Administrator to enable TUN mode (System Proxy mode works without elevation).</p>
</main>
<div class="toast" id="toast" role="status" aria-live="polite"></div>
<script>
let t = null;
function toast(m) {{
  const el = document.getElementById('toast');
  el.textContent = m; el.classList.add('show');
  clearTimeout(t); t = setTimeout(() => el.classList.remove('show'), 2000);
}}
function copyVal(text) {{
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(text).then(() => toast('Copied')).catch(() => fallbackCopy(text));
  }} else {{
    fallbackCopy(text);
  }}
}}
function fallbackCopy(text) {{
  const ta = document.createElement('textarea');
  ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try {{ document.execCommand('copy'); toast('Copied'); }} catch (e) {{ toast('Select text to copy'); }}
  document.body.removeChild(ta);
}}
document.addEventListener('click', (e) => {{
  const btn = e.target.closest('[data-copy]');
  if (btn) copyVal(btn.getAttribute('data-copy') || '');
}});
</script>
</body>
</html>
"""
