"""One-click sing-box (1.12+) cross-platform SOCKS5 client profile & landing page.

Targets official sing-box clients (sing-box MT on iOS/macOS, SFA on Android,
SFW/SFL on Windows/Linux) using the documented URL scheme:
    sing-box://import-remote-profile?url=<encoded>#<name>

Matches the Clash Mi profile's routing, FakeIP DNS, Tailscale MagicDNS/subnet
support, and automatic proxy/direct switching, plus `interrupt_exist_connections`
on both `Auto` (`urltest`) and `Proxy` (`selector`) so long-lived connections
immediately reconnect over the active path on switch. Intentionally omits the
`10.7.0.1` loopback route because sing-box MT on iOS dropped loopback support.
"""

import html
import ipaddress
import json
import re
import urllib.parse
from typing import Any, Sequence

PROFILE_NAME = "iPhone-SOCKS5"
PROXY_TAG = "iPhone-SOCKS5"
GROUP_TAG = "Proxy"
AUTO_TAG = "Auto"
DIRECT_TAG = "direct"
HEALTH_CHECK_URL = "https://cp.cloudflare.com/generate_204"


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
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", (name or "").strip()).strip("-")
    return (safe or PROFILE_NAME)[:32]


def _clean_domain(domain: str) -> str | None:
    d = domain.strip().strip(".").lower()
    if not d or any(ch in d for ch in (",", "\r", "\n", " ", "\t", "#", "'", '"')):
        return None
    return d


def profile_url(host: str, wpad_port: int) -> str:
    """Direct HTTP URL serving the sing-box JSON profile."""
    return "http://%s:%d/singbox.json" % (_format_url_host(host), wpad_port)


def setup_url(host: str, wpad_port: int) -> str:
    """Browser 1-click landing page URL served from the iPhone."""
    return "http://%s:%d/singbox" % (_format_url_host(host), wpad_port)


def install_uri_for_url(url: str, name: str = PROFILE_NAME) -> str:
    """Build a `sing-box://import-remote-profile` deep link for a profile URL."""
    encoded_url = urllib.parse.quote(url, safe="")
    encoded_name = urllib.parse.quote(_clean_name(name), safe="")
    return "sing-box://import-remote-profile?url=%s#%s" % (encoded_url, encoded_name)


def install_uri(host: str, wpad_port: int, name: str = PROFILE_NAME) -> str:
    """Build a `sing-box://import-remote-profile` deep link for 1-click import."""
    return install_uri_for_url(profile_url(host, wpad_port), name)


def response_headers(name: str = PROFILE_NAME) -> list[tuple[str, str]]:
    """Extra HTTP headers for `/singbox.json`."""
    safe = _clean_name(name)
    return [
        ("Content-Disposition", 'attachment; filename="%s.json"' % safe),
    ]


def render_config(
    host: str,
    socks_port: int,
    *,
    tailnet_dns_suffixes: Sequence[str] = ("ts.net", "beta.tailscale.net"),
    tailnet_routes: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network | str] = (),
) -> dict[str, Any]:
    """Generate a self-contained sing-box 1.12+ JSON config dict for this server."""
    raw_host = _strip_brackets(host)
    try:
        ip_obj = ipaddress.ip_address(raw_host)
    except ValueError:
        ip_obj = None

    dns_rules: list[dict[str, Any]] = [
        {
            "domain": ["localhost"],
            "action": "route",
            "server": "dns-local",
        },
        {
            "domain_suffix": [".lan", ".local"],
            "action": "route",
            "server": "dns-local",
        },
    ]

    route_rules: list[dict[str, Any]] = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
    ]

    # Bypass the iPhone proxy host itself to avoid routing loops.
    if ip_obj is not None:
        host_cidr = "%s/32" % ip_obj if ip_obj.version == 4 else "%s/128" % ip_obj
        route_rules.append(
            {
                "ip_cidr": [host_cidr],
                "action": "route",
                "outbound": DIRECT_TAG,
            }
        )
    else:
        clean_host = _clean_domain(raw_host)
        if clean_host:
            dns_rules.append(
                {
                    "domain": [clean_host],
                    "action": "route",
                    "server": "dns-local",
                }
            )
            route_rules.append(
                {
                    "domain": [clean_host],
                    "action": "route",
                    "outbound": DIRECT_TAG,
                }
            )

    dns_rules.append(
        {
            "query_type": ["A", "AAAA"],
            "action": "route",
            "server": "dns-fakeip",
        }
    )

    # Tailscale MagicDNS suffixes and configured subnet routes go through Proxy
    # BEFORE private LAN direct rules (mirrors lib/clashmi.py and make_pac).
    cleaned_suffixes: list[str] = []
    for suffix in tailnet_dns_suffixes:
        cleaned = _clean_domain(suffix)
        if cleaned and cleaned not in cleaned_suffixes:
            cleaned_suffixes.append(cleaned)
    if cleaned_suffixes:
        route_rules.append(
            {
                "domain_suffix": cleaned_suffixes,
                "action": "route",
                "outbound": GROUP_TAG,
            }
        )

    cleaned_routes: list[str] = []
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
        cidr = str(net)
        if cidr not in cleaned_routes:
            cleaned_routes.append(cidr)
    if cleaned_routes:
        route_rules.append(
            {
                "ip_cidr": cleaned_routes,
                "action": "route",
                "outbound": GROUP_TAG,
            }
        )

    # Explicit private/LAN CIDRs instead of `ip_is_private` so Tailscale IPs
    # (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) still fall through to `Proxy`.
    route_rules.extend(
        [
            {
                "domain": ["localhost"],
                "action": "route",
                "outbound": DIRECT_TAG,
            },
            {
                "ip_cidr": [
                    "127.0.0.0/8",
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                    "::1/128",
                    "fe80::/10",
                ],
                "action": "route",
                "outbound": DIRECT_TAG,
            },
        ]
    )

    return {
        "log": {
            "level": "warn",
            "timestamp": True,
        },
        "dns": {
            "servers": [
                {
                    "tag": "dns-local",
                    "type": "local",
                },
                {
                    "tag": "dns-remote",
                    "type": "tcp",
                    "server": "1.1.1.1",
                    "detour": GROUP_TAG,
                },
                {
                    "tag": "dns-fakeip",
                    "type": "fakeip",
                    "inet4_range": "198.18.0.0/15",
                    "inet6_range": "fc00::/18",
                },
            ],
            "rules": dns_rules,
            "final": "dns-remote",
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": [
                    "172.19.0.1/30",
                    "fdfe:dcba:9876::1/126",
                ],
                "auto_route": True,
            }
        ],
        "outbounds": [
            {
                "type": "selector",
                "tag": GROUP_TAG,
                "outbounds": [
                    AUTO_TAG,
                    PROXY_TAG,
                    DIRECT_TAG,
                ],
                "default": AUTO_TAG,
                "interrupt_exist_connections": True,
            },
            {
                "type": "urltest",
                "tag": AUTO_TAG,
                "outbounds": [
                    PROXY_TAG,
                    DIRECT_TAG,
                ],
                "url": HEALTH_CHECK_URL,
                "interval": "20s",
                "tolerance": 150,
                "idle_timeout": "2m",
                "interrupt_exist_connections": True,
            },
            {
                "type": "socks",
                "tag": PROXY_TAG,
                "server": raw_host,
                "server_port": int(socks_port),
                "version": "5",
            },
            {
                "type": "direct",
                "tag": DIRECT_TAG,
            },
        ],
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "dns-local",
            "rules": route_rules,
            "final": GROUP_TAG,
        },
        "experimental": {
            "cache_file": {
                "enabled": True,
                "store_fakeip": True,
            }
        },
    }


def render_json(
    host: str,
    socks_port: int,
    *,
    tailnet_dns_suffixes: Sequence[str] = ("ts.net", "beta.tailscale.net"),
    tailnet_routes: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network | str] = (),
) -> str:
    """Render the sing-box JSON profile as pretty-printed UTF-8 text."""
    return (
        json.dumps(
            render_config(
                host,
                socks_port,
                tailnet_dns_suffixes=tailnet_dns_suffixes,
                tailnet_routes=tailnet_routes,
            ),
            indent=2,
        )
        + "\n"
    )


def render_setup_page(
    host: str,
    socks_port: int,
    http_port: int,
    wpad_port: int,
) -> str:
    """Self-contained cross-platform 1-click sing-box setup page served on port 8088."""
    deep_link = install_uri(host, wpad_port)
    json_url = profile_url(host, wpad_port)
    pac = "http://%s:%d/wpad.dat" % (_format_url_host(host), wpad_port)
    http_addr = "%s:%d" % (_format_url_host(host), http_port)
    socks_addr = "%s:%d" % (_format_url_host(host), socks_port)

    e_deep = html.escape(deep_link, quote=True)
    e_json = html.escape(json_url, quote=True)
    e_pac = html.escape(pac, quote=True)
    e_http = html.escape(http_addr, quote=True)
    e_socks = html.escape(socks_addr, quote=True)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>iPhone SOCKS5 — sing-box</title>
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
  <p class="lead">One-click profile install for <strong>sing-box</strong> (1.12+) on iOS, Android, macOS, Windows, and Linux.</p>

  <section class="card hero">
    <a class="cta" href="{e_deep}">Add to sing-box (1-Click)</a>
    <div class="sub-actions">
      <a class="sub-btn" href="/singbox.json" download="iPhone-SOCKS5.json">Download .json</a>
      <button type="button" class="sub-btn" data-copy="{e_json}">Copy Profile URL</button>
    </div>
  </section>

  <section class="card">
    <div class="row">
      <div class="col"><div class="lbl">sing-box Profile URL</div><code>{e_json}</code></div>
      <button type="button" class="cp" data-copy="{e_json}">Copy</button>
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

  <p class="note">After clicking <strong>Add to sing-box</strong>, save the profile, select <strong>iPhone-SOCKS5</strong>, and turn on the VPN. Automatically switches between your iPhone proxy and direct internet and closes existing connections on switch (<code>interrupt_exist_connections</code>). Need <code>10.7.0.1</code> loopback for iOS sideloading? Use <a href="/clash">Clash Mi</a> instead.</p>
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
