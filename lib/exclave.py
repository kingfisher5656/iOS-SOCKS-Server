"""One-tap Android Exclave SOCKS5 profile import links and setup landing page.

Verified against dyhkwong/Exclave source:
- `AndroidManifest.xml` registers `<data android:scheme="socks" />` (VIEW /
  DEFAULT / BROWSABLE) on `MainActivity` (it does NOT register `socks5`).
- `SOCKSFmt.kt` (`parseSOCKS`) treats `socks://<host>:<port>#<name>` (with an
  explicit port and empty userinfo) as `PROTOCOL_SOCKS5`.
- `MainActivity.kt` (`onNewIntent` -> `importProfile`) opens Exclave's native
  "Import Profile" confirmation dialog in one tap.
"""

import html
import re


def _format_host(host: str) -> str:
    h = host.strip()
    if ":" in h and not h.startswith("["):
        return "[%s]" % h
    return h


def socks_uri(host: str, port: int, name: str = "iPhone-SOCKS5") -> str:
    """Build an Exclave-compatible `socks://` URI (parsed as SOCKS5 with no auth).

    Fragment avoids spaces so Exclave's `parseShareLinks` (which splits on spaces)
    never truncates the URI or leaves literal `%20` in the profile name.
    """
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-") or "iPhone-SOCKS5"
    return "socks://%s:%d#%s" % (_format_host(host), port, safe_name)


def setup_url(host: str, wpad_port: int) -> str:
    return "http://%s:%d/exclave" % (_format_host(host), wpad_port)


def render_setup_page(host: str, socks_port: int, http_port: int, wpad_port: int) -> str:
    """Self-contained mobile page served on the WPAD port for 1-tap Android setup."""
    link = socks_uri(host, socks_port)
    pac = "http://%s:%d/wpad.dat" % (_format_host(host), wpad_port)
    http_addr = "%s:%d" % (_format_host(host), http_port)
    socks_addr = "%s:%d" % (_format_host(host), socks_port)

    e_link = html.escape(link, quote=True)
    e_pac = html.escape(pac, quote=True)
    e_http = html.escape(http_addr, quote=True)
    e_socks = html.escape(socks_addr, quote=True)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Add SOCKS5 to Exclave</title>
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
  font: 15px/1.45 -apple-system, BlinkMacSystemFont, "Roboto", system-ui, sans-serif;
  padding: 20px 16px 36px;
}}
main {{ max-width: 480px; margin: 0 auto; }}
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
.sub-btn {{
  display: block; width: 100%; margin-top: 10px; border: 0; cursor: pointer;
  background: var(--soft); color: var(--acc); font: inherit; font-weight: 600;
  padding: 11px 14px; border-radius: 10px;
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
.note {{ margin: 0 4px; color: var(--muted); font-size: 13px; }}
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
  <p class="lead">One-tap profile import for <strong>Exclave</strong> on Android.</p>

  <section class="card hero">
    <a class="cta" href="{e_link}">Add to Exclave (1-Tap)</a>
    <button type="button" class="sub-btn" onclick="copyVal('{e_link}')">Copy Exclave Profile Link</button>
  </section>

  <section class="card">
    <div class="row">
      <div class="col"><div class="lbl">Exclave URI</div><code>{e_link}</code></div>
      <button type="button" class="cp" onclick="copyVal('{e_link}')">Copy</button>
    </div>
    <div class="row">
      <div class="col"><div class="lbl">SOCKS5 Address</div><code>{e_socks}</code></div>
      <button type="button" class="cp" onclick="copyVal('{e_socks}')">Copy</button>
    </div>
    <div class="row">
      <div class="col"><div class="lbl">HTTP Proxy</div><code>{e_http}</code></div>
      <button type="button" class="cp" onclick="copyVal('{e_http}')">Copy</button>
    </div>
    <div class="row">
      <div class="col"><div class="lbl">PAC URL</div><code>{e_pac}</code></div>
      <button type="button" class="cp" onclick="copyVal('{e_pac}')">Copy</button>
    </div>
  </section>

  <p class="note">After tapping <strong>Add to Exclave</strong>, tap <strong>OK</strong> in Exclave to save the profile, select it, and press Connect. Works with Tailscale &amp; full-device VPN routing on Android.</p>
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
</script>
</body>
</html>
"""
