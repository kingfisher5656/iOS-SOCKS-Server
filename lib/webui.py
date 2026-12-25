"""Lightweight BariStore-style local Web UI and control API for iOS-SOCKS-Server.

Security model (matches BariStore's `web.py`):
- Listens only on `127.0.0.1:<port>`.
- Every dashboard/API route requires a random 128-bit hex path key (`/<key>/...`).
- Checks `Host` header against `127.0.0.1:<port>` / `localhost:<port>` to prevent
  DNS rebinding.
- One-time Home Screen `.mobileconfig` download tokens live under `/profile/<tok>/`
  for 120 seconds so Safari can fetch the configuration profile.
- Uses `ThreadingHTTPServer` with `HTTP/1.0`, short socket timeouts, and ignores
  normal client-dropped socket errors from WKWebView.
"""

import json
import logging
import os
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from . import VERSION, ashell, home, qr

logger = logging.getLogger("webui")

HEAD_WAIT = 15
DROPPED = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout)


def pick_port(preferred: int | None = None) -> int:
    """Return `preferred` if free on 127.0.0.1, else a random high port."""
    def _free(p: int) -> bool:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", p))
            return True
        except OSError:
            return False
        finally:
            s.close()

    if preferred and 1024 <= preferred <= 65535 and _free(preferred):
        return preferred
    for _ in range(64):
        p = 49200 + int.from_bytes(os.urandom(2), "big") % 12000
        if p != 62078 and _free(p):
            return p
    # Let OS pick an ephemeral port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def ask_running(
    port: int,
    key: str,
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = 2.0,
) -> dict[str, Any] | None:
    """Query a running instance's loopback API; returns JSON dict or None."""
    url = "http://127.0.0.1:%d/%s/%s" % (port, key, path.lstrip("/"))
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Host": "127.0.0.1:%d" % port}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<title>SOCKS5 Proxy</title>
<style>
:root {
  --bg: #F2F2F7; --card: #FFFFFF; --text: #0B0D12; --muted: #6C6C73;
  --line: #DCDCE2; --chip: #EDEDF2; --track: #D1D1D6;
  --acc: #15337F; --btn: #15337F; --btn-hi: #1F45A6; --soft: #E7ECF8;
  --good: #1F9D55; --good-bg: #E6F7EE;
  --warn: #B86B00; --warn-bg: #FFF4E5;
  --bad: #D93025; --bad-bg: #FDECEB;
  color-scheme: light dark;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0C0C10; --card: #1B1B20; --text: #F4F4F7; --muted: #9A9AA3;
    --line: #2E2E35; --chip: #26262C; --track: #3A3A42;
    --acc: #97AFFF; --btn: #3456D4; --btn-hi: #4166E4; --soft: #1D2649;
    --good: #3BCB79; --good-bg: #132B1E;
    --warn: #F0A43A; --warn-bg: #2D210E;
    --bad: #FF6159; --bad-bg: #321615;
  }
}
* { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
html { background: var(--bg); -webkit-text-size-adjust: 100%; touch-action: manipulation; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.4 -apple-system, BlinkMacSystemFont, "SF Pro Text", system-ui, sans-serif;
  -webkit-font-smoothing: antialiased;
  padding: calc(12px + env(safe-area-inset-top)) calc(16px + env(safe-area-inset-right)) calc(28px + env(safe-area-inset-bottom)) calc(16px + env(safe-area-inset-left));
}
main { max-width: 600px; margin: 0 auto; }
header { display: flex; align-items: baseline; justify-content: space-between; gap: 10px; margin: 4px 4px 12px; }
h1 { margin: 0; font-size: 28px; font-weight: 750; letter-spacing: -0.02em; }
.ver { font-size: 13px; color: var(--muted); font-weight: 500; }
.banner {
  display: none; padding: 10px 14px; border-radius: 12px; margin-bottom: 12px;
  background: var(--warn-bg); color: var(--warn); font-weight: 600; font-size: 14px;
}
.banner.show { display: block; }
.pills { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.pill {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 6px 11px; border-radius: 999px; font-size: 13px; font-weight: 600;
  background: var(--chip); color: var(--text);
}
.pill.good { background: var(--good-bg); color: var(--good); }
.pill.warn { background: var(--warn-bg); color: var(--warn); }
.pill.bad { background: var(--bad-bg); color: var(--bad); }
.dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; flex: none; }
.sec { margin: 16px 0 6px 6px; font-size: 12px; font-weight: 650; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
.card { background: var(--card); border-radius: 14px; overflow: hidden; }
.row {
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  padding: 12px 14px; position: relative;
}
.row + .row::before {
  content: ""; position: absolute; top: 0; left: 14px; right: 0; height: 0.5px; background: var(--line);
}
.row-col { flex: 1; min-width: 0; }
.label { font-size: 15px; font-weight: 550; }
.sub { font-size: 13px; color: var(--muted); margin-top: 2px; }
code.addr {
  display: block; font: 13.5px/1.3 ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--acc); margin-top: 2px; word-break: break-all;
  -webkit-user-select: text; user-select: text;
}
button {
  font: inherit; border: 0; cursor: pointer; border-radius: 10px;
  padding: 7px 12px; font-weight: 600; font-size: 14px;
  background: var(--soft); color: var(--acc); flex: none;
}
button:active { opacity: 0.72; }
button.primary { background: var(--btn); color: #FFFFFF; }
button.danger { background: var(--bad-bg); color: var(--bad); width: 100%; padding: 12px; font-size: 15px; }
.stats-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 1px; background: var(--line); }
.stat { background: var(--card); padding: 12px 14px; }
.stat-k { font-size: 12px; color: var(--muted); font-weight: 550; }
.stat-v { font-size: 20px; font-weight: 700; margin-top: 2px; font-variant-numeric: tabular-nums; }
.seg {
  display: grid; grid-template-columns: repeat(3, 1fr); gap: 4px;
  background: var(--chip); padding: 3px; border-radius: 10px; width: 100%;
}
.seg.two { grid-template-columns: repeat(2, 1fr); }
.qr-wrap { display: flex; flex-direction: column; align-items: center; padding: 14px; gap: 10px; }
.qr-box {
  width: 196px; height: 196px; padding: 8px; border-radius: 14px; background: #FFFFFF;
  border: 1px solid var(--line); display: flex; align-items: center; justify-content: center;
}
.qr-box img { width: 100%; height: 100%; display: block; image-rendering: pixelated; }
.seg button {
  background: transparent; color: var(--muted); padding: 7px 6px;
  border-radius: 8px; font-size: 13.5px; font-weight: 600;
}
.seg button.on { background: var(--card); color: var(--text); }
.switch {
  position: relative; width: 48px; height: 28px; flex: none; display: inline-block;
}
.switch input { opacity: 0; width: 0; height: 0; position: absolute; }
.slider {
  position: absolute; inset: 0; border-radius: 999px; background: var(--track);
  transition: background-color 0.2s;
}
.slider::after {
  content: ""; position: absolute; left: 2px; top: 2px; width: 24px; height: 24px;
  border-radius: 50%; background: #FFFFFF; transition: transform 0.2s;
}
.switch input:checked + .slider { background: var(--good); }
.switch input:checked + .slider::after { transform: translateX(20px); }
.input-row { display: flex; gap: 8px; width: 100%; margin-top: 6px; }
input[type="text"] {
  flex: 1; min-width: 0; font: 14px/1.3 ui-monospace, SFMono-Regular, Menlo, monospace;
  padding: 8px 10px; border-radius: 10px; border: 1px solid var(--line);
  background: var(--bg); color: var(--text);
}
.logs {
  padding: 10px 14px; font: 12px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--muted); white-space: pre-wrap; word-break: break-word;
  max-height: 150px; overflow-y: auto; -webkit-user-select: text; user-select: text;
}
.hint { margin: 8px 6px 0; font-size: 12.5px; color: var(--muted); line-height: 1.45; }
.toast {
  position: fixed; left: 50%; bottom: calc(20px + env(safe-area-inset-bottom));
  transform: translateX(-50%) translateY(16px);
  background: #1C1C1E; color: #FFFFFF; padding: 10px 16px; border-radius: 999px;
  font-size: 14px; font-weight: 600; opacity: 0; pointer-events: none;
  transition: opacity 0.2s, transform 0.2s; z-index: 20; white-space: nowrap;
}
.toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }
.closed-view { display: none; text-align: center; padding: 64px 20px; }
.closed-view.show { display: block; }
main.hidden { display: none; }
</style>
</head>
<body>
<main id="app">
  <header>
    <h1>SOCKS5 Proxy</h1>
    <span class="ver" id="ver">v--</span>
  </header>

  <div class="banner" id="reconn" role="status">Reconnecting to proxy…</div>
  <div class="banner" id="pause-banner" role="status"></div>

  <div class="pills">
    <span class="pill good" id="pill-status"><span class="dot"></span><span id="status-txt">Running</span></span>
    <span class="pill" id="pill-keepalive"><span class="dot"></span><span id="ka-txt">Keepalive…</span></span>
    <span class="pill" id="pill-net"><span id="net-txt">Detecting network…</span></span>
    <span class="pill" id="pill-ts" style="display:none"><span id="ts-txt">Tailscale</span></span>
  </div>

  <div class="sec">Connect Devices</div>
  <section class="card">
    <div class="row">
      <div class="row-col">
        <div class="label">PAC URL (Recommended)</div>
        <code class="addr" id="pac-url">--</code>
      </div>
      <button type="button" onclick="copyText('pac-url')">Copy</button>
    </div>
    <div class="row">
      <div class="row-col">
        <div class="label">SOCKS5 Proxy</div>
        <code class="addr" id="socks-addr">--</code>
      </div>
      <button type="button" onclick="copyText('socks-addr')">Copy</button>
    </div>
    <div class="row">
      <div class="row-col">
        <div class="label">HTTP Proxy (Android / Fallback)</div>
        <code class="addr" id="http-addr">--</code>
      </div>
      <button type="button" onclick="copyText('http-addr')">Copy</button>
    </div>
  </section>
  <p class="hint" id="net-hint">Start anytime—before or after connecting devices to Personal Hotspot.</p>

  <div class="sec">Clash Mi (1-Click Setup)</div>
  <section class="card">
    <div class="qr-wrap">
      <div class="seg two" role="group" aria-label="Clash Mi QR Mode">
        <button type="button" id="qr-page" class="on" onclick="setQrMode('page')">1-Click Page (Camera)</button>
        <button type="button" id="qr-clash" onclick="setQrMode('clash')">Scan in Clash Mi</button>
      </div>
      <div class="qr-box"><img id="qr-img" alt="Clash Mi QR Code" src="api/qr?kind=page"></div>
      <div class="sub" id="qr-hint" style="text-align:center">Scan with any camera (or open the URL on desktop) for 1-click Clash Mi install.</div>
    </div>
    <div class="row">
      <div class="row-col">
        <div class="label">1-Click Setup Page (All OS)</div>
        <code class="addr" id="clash-page">--</code>
      </div>
      <button type="button" onclick="copyText('clash-page')">Copy</button>
    </div>
    <div class="row">
      <div class="row-col">
        <div class="label">Clash Mi Profile URL</div>
        <code class="addr" id="clash-yaml">--</code>
      </div>
      <button type="button" onclick="copyText('clash-yaml')">Copy</button>
    </div>
  </section>

  <div class="sec">Live Traffic</div>
  <section class="card">
    <div class="stats-grid">
      <div class="stat"><div class="stat-k">Download</div><div class="stat-v" id="st-in">0.00 Mbps</div></div>
      <div class="stat"><div class="stat-k">Upload</div><div class="stat-v" id="st-out">0.00 Mbps</div></div>
      <div class="stat"><div class="stat-k">Active Connections</div><div class="stat-v" id="st-conn">0</div></div>
      <div class="stat"><div class="stat-k">Total Transferred</div><div class="stat-v" id="st-tot">0.00 MB</div></div>
    </div>
    <div class="logs" id="logs" style="display:none"></div>
  </section>

  <div class="sec">Settings</div>
  <section class="card">
    <div class="row">
      <div class="row-col">
        <div class="label">Background Keepalive</div>
        <div class="sub" id="ka-sub">Silent mixed audio keeps a-Shell running behind apps &amp; lock screen</div>
      </div>
      <label class="switch" aria-label="Background Keepalive">
        <input type="checkbox" id="opt-ka" onchange="saveSetting({keepalive: this.checked})">
        <span class="slider"></span>
      </label>
    </div>
    <div class="row">
      <div class="row-col">
        <div class="label">Auto-Stop Without Hotspot</div>
        <div class="sub" id="hs-auto-sub">Stop proxy &amp; keepalive when Personal Hotspot turns off; resume automatically when Hotspot is on in foreground</div>
      </div>
      <label class="switch" aria-label="Auto-Stop Without Hotspot">
        <input type="checkbox" id="opt-hs-auto" onchange="saveSetting({auto_stop_without_hotspot: this.checked})">
        <span class="slider"></span>
      </label>
    </div>
    <div class="row" style="flex-direction:column;align-items:stretch">
      <div class="label">Outgoing Routing</div>
      <div class="seg" role="group" aria-label="Outgoing Routing">
        <button type="button" id="rt-auto" onclick="saveSetting({outgoing_routing:'auto'})">Auto</button>
        <button type="button" id="rt-system" onclick="saveSetting({outgoing_routing:'system'})">System</button>
        <button type="button" id="rt-pinned" onclick="saveSetting({outgoing_routing:'pinned'})">Pinned</button>
      </div>
      <div class="sub" id="rt-sub">Auto pins only on shared Wi-Fi; uses iOS routing on Personal Hotspot.</div>
    </div>
    <div class="row">
      <div class="row-col">
        <div class="label">Use Phone VPN (Pinned Mode)</div>
        <div class="sub">Route through active non-Tailscale VPN when pinned</div>
      </div>
      <label class="switch" aria-label="Use Phone VPN">
        <input type="checkbox" id="opt-vpn" onchange="saveSetting({use_phone_vpn: this.checked})">
        <span class="slider"></span>
      </label>
    </div>
    <div class="row" style="flex-direction:column;align-items:stretch">
      <div class="label">Tailscale Subnet Routes</div>
      <div class="sub">Optional CIDRs sent through proxy in PAC (e.g. 192.168.1.0/24)</div>
      <div class="input-row">
        <input type="text" id="opt-routes" placeholder="192.168.1.0/24, 10.0.0.0/24" autocomplete="off" autocapitalize="off" spellcheck="false">
        <button type="button" class="primary" onclick="saveRoutes()">Save</button>
      </div>
    </div>
  </section>

  <div class="sec">Tools</div>
  <section class="card">
    <div class="row">
      <div class="row-col">
        <div class="label">Add to Home Screen</div>
        <div class="sub" id="home-sub">1-tap icon via profile (Settings › Profile Downloaded › Install)</div>
      </div>
      <button type="button" onclick="addHome()">Install</button>
    </div>
    <div class="row">
      <div class="row-col">
        <div class="label">Check for Update</div>
        <div class="sub" id="upd-sub">Check GitHub for a newer version</div>
      </div>
      <button type="button" id="upd-btn" onclick="checkUpdate()">Check</button>
    </div>
  </section>

  <div style="margin-top:16px">
    <button type="button" class="danger" onclick="stopProxy()">Stop Proxy</button>
  </div>
  <p class="hint" id="foot-hint">You can switch apps or lock your phone while Keepalive is active.</p>
</main>

<div class="closed-view" id="closed">
  <h2>Proxy Stopped</h2>
  <p class="sub">Run <code>socks5</code> in a-Shell to start it again.</p>
</div>

<div class="toast" id="toast" role="status" aria-live="polite"></div>

<script>
let toastTimer = null;
let failCount = 0;
let stopped = false;
let routesDirty = false;
let pendingUpdate = false;
let qrMode = 'page';
let lastQrPayload = '';

function setQrMode(mode) {
  qrMode = mode === 'clash' ? 'clash' : 'page';
  document.getElementById('qr-page').classList.toggle('on', qrMode === 'page');
  document.getElementById('qr-clash').classList.toggle('on', qrMode === 'clash');
  document.getElementById('qr-hint').textContent = qrMode === 'page'
    ? 'Scan with any camera (or open the URL on desktop) for 1-click Clash Mi install.'
    : 'In Clash Mi tap + › Scan QR Code to import the YAML profile directly.';
  lastQrPayload = '';
  poll();
}

const routesInput = document.getElementById('opt-routes');
routesInput.addEventListener('input', () => { routesDirty = true; });

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 2200);
}

function fmtBytes(b) {
  if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
  return (b / 1048576).toFixed(2) + ' MB';
}

function fmtUptime(sec) {
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  if (h > 0) return h + 'h ' + m + 'm';
  if (m > 0) return m + 'm ' + s + 's';
  return s + 's';
}

async function postAction(payload) {
  const r = await fetch('api/action', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  });
  return r.json();
}

async function copyText(id) {
  const text = document.getElementById(id).textContent;
  try {
    const res = await postAction({action: 'copy', text});
    if (res.ok) { showToast('Copied to clipboard'); return; }
  } catch (e) {}
  try {
    await navigator.clipboard.writeText(text);
    showToast('Copied to clipboard');
  } catch (e) {
    showToast('Select text to copy');
  }
}

async function saveSetting(patch) {
  try {
    const res = await postAction({action: 'settings', settings: patch});
    if (res.ok) {
      showToast(res.message || 'Saved');
      poll();
    } else {
      showToast(res.message || 'Could not save');
    }
  } catch (e) {
    showToast('Failed to save');
  }
}

async function saveRoutes() {
  const raw = routesInput.value.split(',').map(s => s.trim()).filter(Boolean);
  routesDirty = false;
  await saveSetting({tailnet_routes: raw});
}

async function addHome() {
  try {
    const res = await postAction({action: 'add_home'});
    if (res.ok) {
      if (res.opened) {
        showToast('Opened in Safari — Allow & Install in Settings');
      } else if (res.url) {
        window.location.href = res.url;
      }
    } else {
      showToast(res.message || 'Could not create profile');
    }
  } catch (e) {
    showToast('Could not create profile');
  }
}

async function checkUpdate() {
  const btn = document.getElementById('upd-btn');
  const sub = document.getElementById('upd-sub');
  if (pendingUpdate) {
    btn.disabled = true;
    sub.textContent = 'Downloading & installing update…';
    try {
      const res = await postAction({action: 'update'});
      if (res.ok) {
        sub.textContent = res.message || 'Updated! Restart socks5 to use the new version.';
        showToast(res.message || 'Updated');
        pendingUpdate = false;
        btn.textContent = 'Done';
      } else {
        sub.textContent = res.message || 'Update failed';
        btn.disabled = false;
      }
    } catch (e) {
      sub.textContent = 'Update failed';
      btn.disabled = false;
    }
    return;
  }
  btn.disabled = true;
  sub.textContent = 'Checking GitHub…';
  try {
    const res = await postAction({action: 'check_update'});
    if (res.ok && res.newer) {
      sub.textContent = 'Version ' + res.newer + ' is available.';
      btn.textContent = 'Update';
      pendingUpdate = true;
    } else if (res.ok) {
      sub.textContent = res.message || 'Already up to date.';
    } else {
      sub.textContent = res.message || 'Could not check for updates.';
    }
  } catch (e) {
    sub.textContent = 'Could not check for updates.';
  }
  btn.disabled = false;
}

async function stopProxy() {
  try {
    const res = await postAction({action: 'quit'});
    if (!res || !res.ok) {
      showToast((res && res.message) || 'Could not stop proxy — try again');
      return;
    }
  } catch (e) {
    showToast('Could not reach proxy — try again');
    return;
  }
  stopped = true;
  document.getElementById('app').classList.add('hidden');
  document.getElementById('closed').classList.add('show');
}

function render(s) {
  document.getElementById('ver').textContent = 'v' + s.version + ' · ' + s.app_name;

  const proxy = s.proxy || {};
  const paused = !!proxy.paused;
  const statusPill = document.getElementById('pill-status');
  const statusTxt = document.getElementById('status-txt');
  const pauseBanner = document.getElementById('pause-banner');
  if (paused) {
    statusPill.className = 'pill warn';
    statusTxt.textContent = proxy.waiting_for_foreground
      ? 'Paused · Open ' + s.app_name + ' to Resume'
      : 'Paused · Waiting for Hotspot';
    let bmsg = proxy.waiting_for_foreground
      ? 'Personal Hotspot is active. Keep ' + s.app_name + ' in the foreground to resume proxy and keepalive.'
      : 'Proxy and keepalive are paused because Personal Hotspot is off. Turn Hotspot on and open ' + s.app_name + ' to resume.';
    if (proxy.last_error) {
      bmsg += ' (Resume error: ' + proxy.last_error + ')';
    }
    pauseBanner.textContent = bmsg;
    pauseBanner.classList.add('show');
  } else {
    statusPill.className = 'pill good';
    statusTxt.textContent = 'Running · ' + fmtUptime(s.stats.uptime_seconds);
    pauseBanner.classList.remove('show');
  }

  const kaPill = document.getElementById('pill-keepalive');
  const kaTxt = document.getElementById('ka-txt');
  const kaSub = document.getElementById('ka-sub');
  if (s.keepalive.active) {
    kaPill.className = 'pill good';
    kaTxt.textContent = 'Keepalive: Active';
    kaSub.textContent = 'Silent mixed audio running' + (s.keepalive.restarts ? ' (' + s.keepalive.restarts + ' recoveries)' : '');
  } else if (paused && s.settings.keepalive) {
    kaPill.className = 'pill warn';
    kaTxt.textContent = 'Keepalive: Paused';
    kaSub.textContent = 'Paused while Personal Hotspot is off — resumes automatically in foreground';
  } else if (s.keepalive.enabled) {
    kaPill.className = 'pill warn';
    kaTxt.textContent = 'Keepalive: Unavailable';
    kaSub.textContent = s.keepalive.error || 'Only active on iOS (a-Shell / a-Shell mini)';
  } else {
    kaPill.className = 'pill';
    kaTxt.textContent = 'Keepalive: Off';
    kaSub.textContent = 'iOS may suspend a-Shell in the background';
  }

  const netPill = document.getElementById('pill-net');
  const netTxt = document.getElementById('net-txt');
  if (s.network.kind === 'hotspot') {
    netPill.className = 'pill good';
    netTxt.textContent = 'Hotspot · ' + s.network.proxy_host;
  } else if (s.network.kind === 'wifi') {
    netPill.className = 'pill';
    netTxt.textContent = 'Wi-Fi · ' + s.network.proxy_host;
  } else {
    netPill.className = 'pill warn';
    netTxt.textContent = 'Waiting for Hotspot…';
  }

  const tsPill = document.getElementById('pill-ts');
  const tsTxt = document.getElementById('ts-txt');
  if (s.network.tailscale_iface) {
    tsPill.style.display = 'inline-flex';
    if (s.network.outgoing_routing === 'system') {
      tsPill.className = 'pill good';
      tsTxt.textContent = 'Tailscale ON';
    } else {
      tsPill.className = 'pill warn';
      tsTxt.textContent = 'Tailscale (Pinned)';
    }
  } else {
    tsPill.style.display = 'none';
  }

  document.getElementById('pac-url').textContent = s.urls.pac;
  document.getElementById('socks-addr').textContent = s.urls.socks;
  document.getElementById('http-addr').textContent = s.urls.http;
  if (s.urls.clash_page) document.getElementById('clash-page').textContent = s.urls.clash_page;
  if (s.urls.clash_yaml) document.getElementById('clash-yaml').textContent = s.urls.clash_yaml;
  const qrPayload = qrMode === 'clash' ? (s.urls.clash_yaml || '') : (s.urls.clash_page || '');
  if (qrPayload && qrPayload !== lastQrPayload) {
    lastQrPayload = qrPayload;
    document.getElementById('qr-img').src = 'api/qr?kind=' + qrMode + '&v=' + encodeURIComponent(qrPayload);
  }

  let hint = s.network.routing_label + ' · DNS: ' + (s.network.use_system_dns ? 'iOS system' : 'cellular custom');
  if (s.network.recoveries > 0) hint += ' · ' + s.network.recoveries + ' socket recoveries';
  document.getElementById('net-hint').textContent = hint;

  document.getElementById('st-in').textContent = s.stats.in_mbps.toFixed(2) + ' Mbps';
  document.getElementById('st-out').textContent = s.stats.out_mbps.toFixed(2) + ' Mbps';
  document.getElementById('st-conn').textContent = String(s.stats.connections);
  document.getElementById('st-tot').textContent = fmtBytes(s.stats.total_bytes);

  const logsEl = document.getElementById('logs');
  if (s.stats.messages && s.stats.messages.length) {
    logsEl.style.display = 'block';
    logsEl.textContent = (s.stats.errors ? 'Errors: ' + s.stats.errors + '\n' : '') + s.stats.messages.slice(-5).join('\n');
  } else {
    logsEl.style.display = 'none';
  }

  document.getElementById('opt-ka').checked = !!s.settings.keepalive;
  document.getElementById('opt-hs-auto').checked = !!s.settings.auto_stop_without_hotspot;
  document.getElementById('opt-vpn').checked = !!s.settings.use_phone_vpn;
  for (const m of ['auto', 'system', 'pinned']) {
    document.getElementById('rt-' + m).classList.toggle('on', s.settings.outgoing_routing === m);
  }
  const rtSub = {
    auto: 'Auto pins cellular on shared Wi-Fi; uses iOS routing on Hotspot (Tailscale works).',
    system: 'iOS routes each connection (Personal Hotspot + Tailscale + normal VPNs).',
    pinned: 'Binds every connection to cellular (or non-Tailscale VPN) even while on Wi-Fi.'
  };
  document.getElementById('rt-sub').textContent = rtSub[s.settings.outgoing_routing] || '';
  if (!routesDirty && document.activeElement !== routesInput) {
    routesInput.value = (s.settings.tailnet_routes || []).join(', ');
  }
}

let polling = false;

async function poll() {
  if (stopped || polling) return;
  polling = true;
  try {
    const url = document.hidden ? 'api/state?hidden=1' : 'api/state';
    const r = await fetch(url, {cache: 'no-store'});
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const data = await r.json();
    failCount = 0;
    document.getElementById('reconn').classList.remove('show');
    render(data);
  } catch (e) {
    failCount += 1;
    if (failCount >= 2 && !stopped) {
      document.getElementById('reconn').classList.add('show');
    }
  } finally {
    polling = false;
  }
}

function sendHiddenBeacon(left) {
  if (stopped) return;
  try {
    navigator.sendBeacon(left ? 'api/hidden?left=1' : 'api/hidden');
  } catch (e) {}
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    sendHiddenBeacon(false);
    return;
  }
  poll();
});
window.addEventListener('pagehide', () => { sendHiddenBeacon(true); });

poll();
setInterval(poll, 1000);
</script>
</body>
</html>
"""


class _DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:
        import sys
        exc = sys.exc_info()[1]
        if not isinstance(exc, DROPPED):
            logger.debug("webui error: %s", exc)


class WebUI:
    """Loopback dashboard & control server with fast suspension recovery and blank-page reload."""

    def __init__(
        self,
        port: int,
        key: str,
        get_state: Callable[[], dict[str, Any]],
        on_action: Callable[[dict[str, Any]], dict[str, Any]],
        *,
        on_reopen: Callable[[], Any] | None = None,
        on_wake: Callable[[], Any] | None = None,
        foreground_probe: Callable[[], bool | None] | None = None,
        watch_tick: float = 0.25,
        suspend_gap: float = 2.0,
        probe_interval: float = 3.0,
        fg_poll_interval: float = 1.0,
        page_wait: float = 1.8,
        cui_idle: float = 3.0,
    ) -> None:
        self.port = port
        self.key = key
        self.get_state = get_state
        self.on_action = on_action
        self._on_reopen = on_reopen
        self._on_wake = on_wake
        self._foreground_probe = foreground_probe
        self.watch_tick = max(0.02, float(watch_tick))
        self.suspend_gap = max(0.1, float(suspend_gap))
        self.probe_interval = max(0.05, float(probe_interval))
        self.fg_poll_interval = max(self.watch_tick, float(fg_poll_interval))
        self.page_wait = max(0.05, float(page_wait))
        self.cui_idle = max(0.05, float(cui_idle))

        self._server: _DashboardServer | None = None
        self._thread: threading.Thread | None = None
        self._watch_thread: threading.Thread | None = None
        self._stopped = threading.Event()
        self._guard = threading.Lock()
        self._lock = threading.Lock()
        self._profiles: dict[str, tuple[float, bytes]] = {}
        self._shown_at: float = 0.0
        self._hidden_since: float | None = None
        self._ui_open: bool = False

    def mark_ui_opened(self) -> None:
        """Record that the dashboard was explicitly opened in a-Shell's browser."""
        with self._lock:
            self._ui_open = True
            self._hidden_since = None

    def mark_ui_closed(self) -> None:
        """Record that the user returned to the terminal CUI."""
        with self._lock:
            self._ui_open = False
            self._hidden_since = None

    def is_ui_open(self) -> bool:
        with self._lock:
            return self._ui_open

    def _record_shown(self, *, mark_open: bool) -> None:
        now = time.monotonic()
        with self._lock:
            self._shown_at = now
            self._hidden_since = None
            if mark_open:
                self._ui_open = True

    def _record_hidden(self) -> None:
        now = time.monotonic()
        with self._lock:
            if self._hidden_since is None:
                self._hidden_since = now

    def url(self) -> str:
        return "http://127.0.0.1:%d/%s/" % (self.port, self.key)

    def create_profile_url(self) -> str:
        """Create a short-lived one-time URL for the Home Screen .mobileconfig."""
        token = os.urandom(16).hex()
        payload = home.build_profile()
        now = time.monotonic()
        with self._lock:
            # Prune expired tokens
            self._profiles = {
                k: v for k, v in self._profiles.items() if now - v[0] < 180
            }
            self._profiles[token] = (now, payload)
        return "http://127.0.0.1:%d/profile/%s/SOCKS5-Proxy.mobileconfig" % (
            self.port,
            token,
        )

    def _get_profile(self, token: str) -> bytes | None:
        now = time.monotonic()
        with self._lock:
            entry = self._profiles.get(token)
            if entry is None:
                return None
            if now - entry[0] > 180:
                self._profiles.pop(token, None)
                return None
            return entry[1]

    def _make_handler(self):
        ui = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"
            timeout = HEAD_WAIT

            def log_message(self, fmt, *args):
                pass

            def _send(self, code: int, body: bytes | str = b"", kind: str = "text/plain; charset=utf-8", extra=()):
                raw = body.encode("utf-8") if isinstance(body, str) else body
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", kind)
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Referrer-Policy", "no-referrer")
                    for k, v in extra:
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(raw)
                except DROPPED:
                    pass

            def _check_host(self) -> bool:
                host = self.headers.get("Host") or ""
                return host in ("127.0.0.1:%d" % ui.port, "localhost:%d" % ui.port)

            def _route(self) -> tuple[str, str] | None:
                if not self._check_host():
                    self._send(403)
                    return None
                rest = self.path.lstrip("/")
                key, slash, route = rest.partition("/")
                if key != ui.key:
                    self._send(404)
                    return None
                if not slash:
                    self._send(301, extra=[("Location", "/%s/" % ui.key)])
                    return None
                route, _, query = ("/" + route).partition("?")
                return route, query

            def do_GET(self):
                if self.path.startswith("/profile/") and self._check_host():
                    parts = self.path.split("/")
                    token = parts[2] if len(parts) > 2 else ""
                    data = ui._get_profile(token)
                    if data is None:
                        self._send(404)
                        return
                    self._send(
                        200,
                        data,
                        home.PROFILE_MIME,
                        extra=[("Content-Disposition", 'attachment; filename="SOCKS5-Proxy.mobileconfig"')],
                    )
                    return

                routed = self._route()
                if routed is None:
                    return
                route, query = routed
                if route == "/":
                    ui.mark_ui_opened()
                    self._send(200, DASHBOARD_HTML, "text/html; charset=utf-8")
                elif route == "/api/ping":
                    self._send(
                        200,
                        json.dumps({"ok": True, "version": VERSION, "pid": os.getpid()}),
                        "application/json",
                    )
                elif route == "/api/state":
                    qs = urllib.parse.parse_qs(query, keep_blank_values=True)
                    if "passive" not in qs:
                        if "hidden" in qs:
                            ui._record_hidden()
                        else:
                            ui._record_shown(mark_open=True)
                    self._send(200, json.dumps(ui.get_state()), "application/json")
                elif route == "/api/qr":
                    qs = urllib.parse.parse_qs(query)
                    kind = (qs.get("kind") or ["page"])[0]
                    urls = ui.get_state().get("urls") or {}
                    target = urls.get("clash_yaml") if kind == "clash" else urls.get("clash_page")
                    if not target:
                        self._send(404)
                        return
                    try:
                        svg = qr.to_svg(str(target))
                    except ValueError as e:
                        self._send(400, str(e))
                        return
                    self._send(200, svg, "image/svg+xml; charset=utf-8")
                else:
                    self._send(404)

            def do_POST(self):
                routed = self._route()
                if routed is None:
                    return
                route, _ = routed
                if route == "/api/hidden":
                    try:
                        length = int(self.headers.get("Content-Length") or 0)
                    except ValueError:
                        self._send(400)
                        return
                    if length < 0 or length > 1024:
                        self._send(413)
                        return
                    if length:
                        self.rfile.read(length)
                    ui._record_hidden()
                    self._send(204)
                    return
                if route != "/api/action":
                    self._send(404)
                    return
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    self._send(400)
                    return
                if length < 0 or length > 65536:
                    self._send(413)
                    return
                raw = self.rfile.read(length) if length else b"{}"
                try:
                    payload = json.loads(raw.decode("utf-8"))
                except ValueError:
                    self._send(400)
                    return
                if not isinstance(payload, dict):
                    self._send(400)
                    return
                try:
                    result = ui.on_action(payload)
                except Exception as e:
                    result = {"ok": False, "message": str(e)}
                self._send(200, json.dumps(result), "application/json")

        return Handler

    def _start_server_locked(self) -> None:
        srv = _DashboardServer(("127.0.0.1", self.port), self._make_handler())

        def _serve() -> None:
            try:
                srv.serve_forever(poll_interval=0.25)
            except OSError as e:
                logger.debug("webui serve loop exited: %s", e)

        t = threading.Thread(target=_serve, daemon=True, name="webui")
        self._server = srv
        self._thread = t
        t.start()

    def _stop_server_locked(self) -> None:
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

    def start(self) -> None:
        self._stopped.clear()
        with self._guard:
            self._stop_server_locked()
            self._start_server_locked()
            if self._watch_thread is None or not self._watch_thread.is_alive():
                wt = threading.Thread(target=self._watch_loop, daemon=True, name="webui-watch")
                self._watch_thread = wt
                wt.start()

    def stop(self) -> None:
        self._stopped.set()
        with self._guard:
            self._stop_server_locked()
            wt = self._watch_thread
            self._watch_thread = None
        if wt is not None and wt is not threading.current_thread():
            wt.join(timeout=2.0)

    def restart(self) -> None:
        with self._guard:
            if self._stopped.is_set():
                return
            self._stop_server_locked()
            self._start_server_locked()

    def _restart_with_retry(self, attempts: int = 12, delay: float = 0.25) -> bool:
        for _ in range(attempts):
            if self._stopped.is_set():
                return False
            try:
                self.restart()
                return True
            except OSError as e:
                logger.debug("webui restart retry: %s", e)
                if self._stopped.wait(delay):
                    return False
        return False

    def _check_foreground(self) -> bool:
        if self._foreground_probe is None:
            return True
        try:
            fg = self._foreground_probe()
        except Exception:
            return False
        return True if fg is None else bool(fg)

    def _notify_wake(self) -> None:
        if self._on_wake is None or self._stopped.is_set():
            return
        try:
            self._on_wake()
        except Exception as e:
            logger.debug("webui wake callback failed: %s", e)

    def _watch_loop(self) -> None:
        """Detect iOS suspension & foreground resumes fast, rebuild reclaimed sockets,
        and reopen a-Shell's internalbrowser if WKWebView went blank white."""
        last_wall = time.time()
        last_probe = time.monotonic()
        last_fg_poll = 0.0
        misses = 0
        prev_fg: bool | None = None
        cur_fg = True
        fg_since: float | None = None
        pending_check = False
        check_started: float | None = None

        while not self._stopped.wait(self.watch_tick):
            now_wall = time.time()
            now_mono = time.monotonic()
            suspended = (now_wall - last_wall) > self.suspend_gap
            woke_now = False

            if suspended:
                logger.info(
                    "WebUI detected suspension (%.1fs); verifying listener",
                    now_wall - last_wall,
                )
                if not self.answers(timeout=0.5):
                    self._restart_with_retry()
                misses = 0
                last_probe = time.monotonic()
                fg_since = None
                woke_now = True
                if self.is_ui_open():
                    pending_check = True
                    check_started = None

            # Poll iOS foreground state immediately on wake/pending check, otherwise every fg_poll_interval.
            if self._foreground_probe is not None and (
                suspended
                or pending_check
                or prev_fg is None
                or (now_mono - last_fg_poll) >= self.fg_poll_interval
            ):
                cur_fg = self._check_foreground()
                last_fg_poll = time.monotonic()
                now_mono = last_fg_poll
                if cur_fg:
                    if prev_fg is False:
                        if not self.answers(timeout=0.5):
                            self._restart_with_retry()
                        misses = 0
                        last_probe = time.monotonic()
                        fg_since = now_mono
                        woke_now = True
                        if self.is_ui_open():
                            pending_check = True
                            check_started = None
                    elif fg_since is None:
                        fg_since = now_mono
                else:
                    fg_since = None
                    check_started = None
                prev_fg = cur_fg
            elif self._foreground_probe is None:
                cur_fg = True
                if fg_since is None:
                    fg_since = now_mono

            if woke_now:
                self._notify_wake()

            # Periodic loopback health probe (handles silent socket reclamation without a big wall jump).
            now_mono = time.monotonic()
            if not suspended and (now_mono - last_probe) >= self.probe_interval:
                last_probe = now_mono
                if self.answers(timeout=1.0):
                    misses = 0
                else:
                    misses += 1
                    if misses >= 2:
                        logger.info("WebUI listener stopped answering (%d); restarting", misses)
                        self._restart_with_retry()
                        misses = 0
                        if self.is_ui_open():
                            pending_check = True
                            check_started = None

            # If user dismissed internalbrowser back to CUI while a-Shell stayed in foreground,
            # stop expecting the dashboard to stay open across future app switches.
            if cur_fg and not pending_check and fg_since is not None:
                with self._lock:
                    ui_open = self._ui_open
                    hidden_since = self._hidden_since
                if (
                    ui_open
                    and hidden_since is not None
                    and hidden_since >= fg_since
                    and (now_mono - hidden_since) >= self.cui_idle
                ):
                    with self._lock:
                        if self._hidden_since is not None and self._hidden_since >= fg_since:
                            self._ui_open = False
                    logger.info("WebUI hidden in foreground; treating dashboard as closed")

            # After waking from suspension or returning to foreground, if the dashboard
            # does not send a visible request within page_wait, reopen it in internalbrowser.
            if pending_check:
                if not self.is_ui_open() or self._on_reopen is None:
                    pending_check = False
                    check_started = None
                elif cur_fg:
                    now_mono = time.monotonic()
                    if check_started is None:
                        check_started = now_mono
                    with self._lock:
                        shown_at = self._shown_at
                    if shown_at >= check_started:
                        pending_check = False
                        check_started = None
                    elif (now_mono - check_started) >= self.page_wait:
                        wait_origin = check_started
                        pending_check = False
                        check_started = None
                        if not self._stopped.is_set():
                            if not self.answers(timeout=0.5):
                                self._restart_with_retry()
                            with self._lock:
                                still_open = self._ui_open
                                shown_now = self._shown_at
                            if not self._stopped.is_set() and still_open and shown_now < wait_origin:
                                cur_fg = self._check_foreground()
                                prev_fg = cur_fg
                                if not cur_fg:
                                    fg_since = None
                                    pending_check = True
                                else:
                                    logger.info("Dashboard silent after foreground resume; reopening Web UI")
                                    try:
                                        reopened = self._on_reopen()
                                    except Exception as e:
                                        logger.debug("WebUI reopen failed: %s", e)
                                        reopened = False
                                    if reopened is not False:
                                        with self._lock:
                                            self._hidden_since = None

            # Update after checks so a slow probe/restart never looks like an iOS suspension.
            last_wall = time.time()

    def answers(self, timeout: float = 1.5) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=timeout) as s:
                s.settimeout(timeout)
                req = (
                    "GET /%s/api/ping HTTP/1.0\r\nHost: 127.0.0.1:%d\r\n\r\n"
                    % (self.key, self.port)
                ).encode("ascii")
                s.sendall(req)
                return s.recv(16).startswith(b"HTTP/1.0 200")
        except OSError:
            return False
