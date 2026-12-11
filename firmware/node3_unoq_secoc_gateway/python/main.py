import json
import time
import queue
import socket
import os
import base64
import hmac
import threading
from collections import deque
from datetime import datetime
from urllib.parse import urlparse, parse_qs
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from arduino.app_utils import Bridge, App

HTTP_PORT = 8080
HTTP_HOST = os.environ.get("AEGIS_HTTP_HOST", "127.0.0.1")
DASHBOARD_USER = os.environ.get("AEGIS_DASHBOARD_USER", "")
DASHBOARD_PASSWORD = os.environ.get("AEGIS_DASHBOARD_PASSWORD", "")
LOG_FILE  = "/home/arduino/aegis_forensic_events.jsonl"
MAX_LOG_BYTES = 2 * 1024 * 1024
ALLOWED_CMDS = frozenset({"z", "1", "3", "A", "R", "H", "W", "K"})
HIST_LEN  = 90
MAX_EVENTS = 120

if HTTP_HOST not in ("127.0.0.1", "::1", "localhost") and not (DASHBOARD_USER and DASHBOARD_PASSWORD):
    raise RuntimeError("LAN binding requires AEGIS_DASHBOARD_USER and AEGIS_DASHBOARD_PASSWORD")
if bool(DASHBOARD_USER) != bool(DASHBOARD_PASSWORD):
    raise RuntimeError("Set both AEGIS_DASHBOARD_USER and AEGIS_DASHBOARD_PASSWORD")

log_lock = threading.Lock()

state_lock = threading.Lock()
sse_lock = threading.Lock()
sse_clients = set()

last_alert_ts = 0.0
rx_timestamps = deque(maxlen=40)
sample_seq = 0

live_state = {
    "summary": {},
    "events": [],
    "throttle_hist": [],
    "brake_hist": [],
    "steer_hist": [],
    "p50_hist": [],
    "p99_hist": [],
    "bus_hist": [],
    "event_marks": [],   # Aligned per sample: "" | "ATK" | "AUTH" | "FS"
    "threat": "BOOTING",
    "log_count": 0,
    "rx_hz": 0.0,
    "seq": 0
}
pending_mark = ""


def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "robucomp.local"


def compute_threat_locked():
    s = live_state["summary"]
    if not s:
        return "BOOTING"
    if s.get("failsafe"):
        return "FAILSAFE"
    if time.time() - last_alert_ts < 2.2:
        return "ATTACK"
    return "SECURE"


def compute_rx_hz_locked():
    now = time.time()
    while rx_timestamps and (now - rx_timestamps[0] > 3.0):
        rx_timestamps.popleft()
    n = len(rx_timestamps)
    if n < 2:
        return 0.0
    span = max(0.25, rx_timestamps[-1] - rx_timestamps[0])
    return round((n - 1) / span, 1)


def snapshot_state_json():
    with state_lock:
        live_state["threat"] = compute_threat_locked()
        live_state["rx_hz"] = compute_rx_hz_locked()
        return json.dumps(live_state, separators=(",", ":"))


def broadcast_sse(payload_str: str):
    dead = []
    with sse_lock:
        clients = list(sse_clients)
    for q in clients:
        try:
            if q.full():
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
            q.put_nowait(payload_str)
        except Exception:
            dead.append(q)
    if dead:
        with sse_lock:
            for q in dead:
                sse_clients.discard(q)


def on_soc_msg(raw_json: str):
    """Receives compact (<200B) JSON from STM32U585 via RouterBridge."""
    global last_alert_ts, sample_seq, pending_mark
    try:
        r = json.loads(raw_json)
    except Exception:
        return

    now = time.time()
    wall = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    t = r.get("t", "")
    updated = False

    if t == "S":
        d = {
            "p": r.get("p", 1), "atomic": r.get("a", 1), "hw_aes": r.get("h", 0),
            "ke": r.get("k", 1), "ok": r.get("ok", 0), "rep": r.get("rp", 0),
            "win": r.get("wn", 0), "mac": r.get("mc", 0), "uid": r.get("ui", 0),
            "resync_ok": r.get("ro", 0), "rekey": r.get("rk", 0), "flood": r.get("fl", 0),
            "failsafe": r.get("fs", 0), "bus_pct": r.get("bl", 0.0),
            "p50_us": r.get("p50", 0.0), "p99_us": r.get("p99", 0.0), "fast_us": r.get("fp", 0.0),
            "steer": r.get("st", 0), "thr": r.get("th", 0), "brk": r.get("br", 0),
            "v10": r.get("v", 480), "temp": r.get("tp", 31), "wall": wall
        }
        with state_lock:
            rx_timestamps.append(now)
            sample_seq += 1
            live_state["seq"] = sample_seq
            live_state["summary"] = d

            live_state["throttle_hist"].append(round(d["thr"] / 10.0, 1))
            live_state["brake_hist"].append(round(float(d["brk"]), 1))
            live_state["steer_hist"].append(round(d["steer"] / 10.0, 1))
            live_state["p50_hist"].append(round(float(d["p50_us"]), 2))
            live_state["p99_hist"].append(round(float(d["p99_us"]), 2))
            live_state["bus_hist"].append(round(float(d["bus_pct"]), 1))

            mark = "FS" if d["failsafe"] else pending_mark
            live_state["event_marks"].append(mark)
            pending_mark = ""

            for k in (
                "throttle_hist", "brake_hist", "steer_hist",
                "p50_hist", "p99_hist", "bus_hist", "event_marks"
            ):
                if len(live_state[k]) > HIST_LEN:
                    live_state[k] = live_state[k][-HIST_LEN:]

            live_state["threat"] = compute_threat_locked()
            live_state["rx_hz"] = compute_rx_hz_locked()
            updated = True

    elif t in ("DROP", "IDS_ALERT", "FAILSAFE", "RESYNC_OK", "REKEY_OK"):
        ev = {
            "wall": wall, "type": t, "id": r.get("id", ""), "ch": r.get("ch", ""),
            "reason": r.get("rs", ""), "lat_us": r.get("lu", 0.0),
            "frag": r.get("fg", 0), "delta": r.get("dl", 0)
        }
        if t in ("DROP", "IDS_ALERT", "FAILSAFE"):
            last_alert_ts = now
        try:
            with log_lock:
                if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) >= MAX_LOG_BYTES:
                    os.replace(LOG_FILE, LOG_FILE + ".1")
                with open(LOG_FILE, "a", encoding="utf-8") as f:
                    f.write(json.dumps(ev) + "\n")
        except OSError:
            pass
        with state_lock:
            if t == "FAILSAFE":
                pending_mark = "FS"
            elif t in ("DROP", "IDS_ALERT"):
                pending_mark = "ATK"
            elif pending_mark == "":
                pending_mark = "AUTH"

            live_state["log_count"] += 1
            live_state["events"].insert(0, ev)
            if len(live_state["events"]) > MAX_EVENTS:
                live_state["events"] = live_state["events"][:MAX_EVENTS]
            live_state["threat"] = compute_threat_locked()
            updated = True

    if updated:
        broadcast_sse(snapshot_state_json())


HTML_PAGE = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta name="theme-color" content="#030712">
  <title>AEGISBUS // 3D-4D SECOC HIL COMMAND</title>
  <style>
    :root {
      color-scheme: dark;
      --bg-void: #030712;
      --bg-base: #070d19;
      --bg-panel: rgba(11, 18, 33, 0.88);
      --bg-elevated: rgba(17, 27, 48, 0.92);
      --bg-inset: #050a14;
      --border-dim: rgba(148, 163, 184, 0.13);
      --border-mid: rgba(148, 163, 184, 0.24);
      --border-hi: rgba(56, 189, 248, 0.55);
      --text-primary: #f1f5f9;
      --text-secondary: #94a3b8;
      --text-muted: #64748b;
      --cyan: #38bdf8;
      --cyan-dim: rgba(56, 189, 248, 0.14);
      --emerald: #10b981;
      --emerald-bright: #34d399;
      --emerald-dim: rgba(16, 185, 129, 0.15);
      --amber: #f59e0b;
      --amber-bright: #fbbf24;
      --amber-dim: rgba(245, 158, 11, 0.16);
      --crimson: #ef4444;
      --crimson-bright: #f87171;
      --crimson-dim: rgba(239, 68, 68, 0.18);
      --violet: #a78bfa;
      --violet-dim: rgba(167, 139, 250, 0.15);
      --mono: "JetBrains Mono", "SFMono-Regular", ui-monospace, Consolas, Menlo, monospace;
      --sans: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --radius: 10px;
      --dock-h: 62px;
    }

    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    html {
      background: var(--bg-void);
      font-size: 14px;
      scroll-behavior: smooth;
      -webkit-tap-highlight-color: transparent;
    }

    body {
      min-height: 100vh;
      color: var(--text-primary);
      font-family: var(--sans);
      font-variant-numeric: tabular-nums;
      background-color: var(--bg-void);
      background-image:
        radial-gradient(ellipse 65% 40% at 15% 0%, rgba(56, 189, 248, 0.10), transparent 55%),
        radial-gradient(ellipse 55% 35% at 88% 8%, rgba(16, 185, 129, 0.07), transparent 50%),
        linear-gradient(rgba(148, 163, 184, 0.03) 1px, transparent 1px),
        linear-gradient(90deg, rgba(148, 163, 184, 0.03) 1px, transparent 1px);
      background-size: 100% 100%, 100% 100%, 32px 32px, 32px 32px;
      padding: 14px clamp(10px, 2vw, 24px) 28px;
      overflow-x: hidden;
      -webkit-font-smoothing: antialiased;
    }

    /* Alert screen-edge aura during active attack */
    body.state-attack::after {
      content: "";
      position: fixed;
      inset: 0;
      pointer-events: none;
      z-index: 90;
      box-shadow: inset 0 0 60px rgba(239, 68, 68, 0.24);
      animation: edgePulse 0.7s ease-in-out infinite alternate;
    }
    body.state-failsafe::after {
      content: "";
      position: fixed;
      inset: 0;
      pointer-events: none;
      z-index: 90;
      box-shadow: inset 0 0 55px rgba(245, 158, 11, 0.24);
    }
    @keyframes edgePulse {
      from { opacity: 0.45; }
      to   { opacity: 1; }
    }

    .workstation {
      max-width: 1620px;
      margin: 0 auto;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    /* ---------- TOP COMMAND HEADER ---------- */
    .cmd-bar {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      align-items: center;
      gap: 14px;
      background: linear-gradient(180deg, rgba(15, 24, 44, 0.94), rgba(9, 15, 29, 0.96));
      border: 1px solid var(--border-mid);
      border-top: 2px solid var(--cyan);
      border-radius: var(--radius);
      padding: 12px 16px;
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.5);
      backdrop-filter: blur(12px);
    }

    .brand-cluster { display: flex; align-items: center; gap: 13px; min-width: 0; }

    .hex-shield {
      width: 44px;
      height: 44px;
      flex: 0 0 44px;
      display: grid;
      place-items: center;
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.2), rgba(16, 185, 129, 0.08));
      border: 1px solid rgba(56, 189, 248, 0.45);
      border-radius: 8px;
      color: var(--cyan);
      box-shadow: 0 0 18px rgba(56, 189, 248, 0.16);
    }

    .sys-kicker {
      font-family: var(--mono);
      font-size: 9.5px;
      font-weight: 700;
      letter-spacing: 0.16em;
      color: var(--cyan);
      text-transform: uppercase;
      margin-bottom: 2px;
    }

    .sys-title {
      font-size: clamp(16px, 1.8vw, 21px);
      font-weight: 800;
      letter-spacing: 0.04em;
      color: #fff;
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .rev-pill {
      font-family: var(--mono);
      font-size: 9.5px;
      font-weight: 700;
      padding: 2px 7px;
      border-radius: 4px;
      background: rgba(56, 189, 248, 0.12);
      border: 1px solid rgba(56, 189, 248, 0.28);
      color: var(--cyan);
      letter-spacing: 0.08em;
    }

    .sys-sub {
      font-size: 11px;
      color: var(--text-secondary);
      margin-top: 3px;
    }

    .status-cluster {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      justify-content: flex-end;
    }

    .audio-btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 7px 11px;
      border-radius: 6px;
      background: var(--bg-inset);
      border: 1px solid var(--border-mid);
      color: var(--text-secondary);
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.08em;
      cursor: pointer;
      transition: border-color 140ms, color 140ms, background 140ms;
    }
    .audio-btn:hover { border-color: var(--border-hi); color: #fff; }
    .audio-btn.armed {
      background: var(--cyan-dim);
      border-color: rgba(56, 189, 248, 0.5);
      color: var(--cyan);
    }

    .link-badge {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 7px 11px;
      border-radius: 6px;
      background: var(--bg-inset);
      border: 1px solid var(--border-mid);
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.07em;
      color: var(--text-secondary);
    }

    .led {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--text-muted);
      flex: 0 0 8px;
    }
    .link-badge.online { border-color: rgba(16, 185, 129, 0.4); color: var(--emerald-bright); }
    .link-badge.online .led { background: var(--emerald-bright); box-shadow: 0 0 10px var(--emerald); }
    .link-badge.offline { border-color: rgba(239, 68, 68, 0.45); color: var(--crimson-bright); }
    .link-badge.offline .led { background: var(--crimson-bright); box-shadow: 0 0 10px var(--crimson); }

    .threat-state {
      display: inline-flex;
      align-items: center;
      gap: 9px;
      padding: 7px 13px;
      border-radius: 6px;
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 800;
      letter-spacing: 0.09em;
      border: 1px solid var(--border-mid);
      background: rgba(100, 116, 139, 0.14);
      color: var(--text-secondary);
      text-transform: uppercase;
    }
    .threat-state.secure {
      background: var(--emerald-dim);
      border-color: rgba(16, 185, 129, 0.5);
      color: var(--emerald-bright);
    }
    .threat-state.secure .led { background: var(--emerald-bright); box-shadow: 0 0 12px var(--emerald); }
    .threat-state.attack {
      background: var(--crimson-dim);
      border-color: rgba(239, 68, 68, 0.72);
      color: #fca5a5;
      animation: alarmPulse 0.5s infinite alternate;
    }
    .threat-state.attack .led { background: var(--crimson); box-shadow: 0 0 14px var(--crimson); }
    .threat-state.failsafe {
      background: var(--amber-dim);
      border-color: rgba(245, 158, 11, 0.6);
      color: var(--amber-bright);
    }
    .threat-state.failsafe .led { background: var(--amber); box-shadow: 0 0 12px var(--amber); }

    @keyframes alarmPulse {
      from { box-shadow: 0 0 0 rgba(239, 68, 68, 0); }
      to   { box-shadow: 0 0 22px rgba(239, 68, 68, 0.42); }
    }

    /* ---------- DUAL-PROCESSOR ARCHITECTURE STRIP ---------- */
    .pipeline-bar {
      display: grid;
      grid-template-columns: 1fr 68px 1fr 68px 1fr;
      align-items: center;
      background: var(--bg-panel);
      border: 1px solid var(--border-dim);
      border-radius: var(--radius);
      padding: 9px 14px;
      gap: 8px;
    }

    .node-box {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      background: var(--bg-inset);
      border: 1px solid var(--border-dim);
      border-radius: 7px;
      padding: 8px 11px;
      min-width: 0;
    }

    .node-meta { min-width: 0; }
    .node-role {
      font-family: var(--mono);
      font-size: 9px;
      font-weight: 700;
      letter-spacing: 0.12em;
      color: var(--text-muted);
      text-transform: uppercase;
    }
    .node-name {
      font-size: 12px;
      font-weight: 700;
      color: var(--text-primary);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      margin-top: 2px;
    }
    .node-chip {
      font-family: var(--mono);
      font-size: 9.5px;
      font-weight: 700;
      padding: 3px 7px;
      border-radius: 4px;
      background: var(--cyan-dim);
      color: var(--cyan);
      border: 1px solid rgba(56, 189, 248, 0.3);
      white-space: nowrap;
      flex: 0 0 auto;
    }

    .bus-trace {
      position: relative;
      height: 3px;
      border-radius: 2px;
      background: rgba(148, 163, 184, 0.16);
      overflow: hidden;
    }
    .bus-trace::after {
      content: "";
      position: absolute;
      inset: 0;
      left: -45%;
      width: 45%;
      background: linear-gradient(90deg, transparent, var(--cyan), #fff, transparent);
      animation: busFlow 1.25s linear infinite;
    }
    .bus-trace.is-attack::after {
      background: linear-gradient(90deg, transparent, var(--crimson), #fca5a5, transparent);
      animation-duration: 0.45s;
    }
    @keyframes busFlow {
      0% { left: -45%; }
      100% { left: 105%; }
    }

    /* ---------- HERO STAGE: 3D/4D DIGITAL TWIN + ACTUATOR DECK ---------- */
    .hero-stage {
      display: grid;
      grid-template-columns: minmax(0, 1.48fr) minmax(320px, 0.85fr);
      gap: 12px;
      align-items: stretch;
    }

    .twin-panel {
      position: relative;
      background: linear-gradient(180deg, rgba(10, 17, 32, 0.95), rgba(5, 9, 18, 0.98));
      border: 1px solid var(--border-mid);
      border-radius: var(--radius);
      overflow: hidden;
      display: flex;
      flex-direction: column;
      min-height: 410px;
      box-shadow: 0 16px 40px rgba(0, 0, 0, 0.45);
    }

    .twin-toolbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
      padding: 10px 14px;
      border-bottom: 1px solid var(--border-dim);
      background: rgba(8, 13, 25, 0.82);
      z-index: 3;
    }

    .twin-title-wrap h2 {
      font-size: 12px;
      font-weight: 800;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: #fff;
    }
    .twin-title-wrap span {
      font-family: var(--mono);
      font-size: 9.5px;
      color: var(--text-muted);
    }

    .cam-controls {
      display: flex;
      align-items: center;
      gap: 5px;
      flex-wrap: wrap;
    }

    .pill-btn {
      font-family: var(--mono);
      font-size: 9.5px;
      font-weight: 700;
      letter-spacing: 0.06em;
      padding: 5px 9px;
      border-radius: 5px;
      background: var(--bg-inset);
      border: 1px solid var(--border-dim);
      color: var(--text-secondary);
      cursor: pointer;
      transition: all 140ms ease;
    }
    .pill-btn:hover { border-color: var(--border-hi); color: #fff; }
    .pill-btn.active {
      background: var(--cyan-dim);
      border-color: rgba(56, 189, 248, 0.55);
      color: var(--cyan);
    }
    .pill-btn.mode-4d.active {
      background: var(--violet-dim);
      border-color: rgba(167, 139, 250, 0.6);
      color: var(--violet);
    }

    .twin-viewport {
      position: relative;
      flex: 1 1 auto;
      min-height: 330px;
      background:
        radial-gradient(circle at 50% 48%, rgba(56, 189, 248, 0.07), transparent 64%),
        #040812;
      touch-action: none;
      cursor: grab;
      user-select: none;
    }
    .twin-viewport:active { cursor: grabbing; }

    #twinCanvas {
      display: block;
      width: 100%;
      height: 100%;
    }

    .hud-overlay-tl, .hud-overlay-bl, .hud-overlay-br {
      position: absolute;
      pointer-events: none;
      font-family: var(--mono);
      font-size: 9.5px;
      z-index: 2;
    }
    .hud-overlay-tl {
      top: 10px;
      left: 12px;
      display: flex;
      flex-direction: column;
      gap: 4px;
      color: var(--text-secondary);
    }
    .hud-tag {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 8px;
      border-radius: 4px;
      background: rgba(5, 10, 20, 0.78);
      border: 1px solid var(--border-dim);
      backdrop-filter: blur(6px);
      width: fit-content;
    }
    .hud-tag strong { color: var(--cyan); }
    .hud-overlay-bl {
      bottom: 10px;
      left: 12px;
      color: var(--text-muted);
      background: rgba(5, 10, 20, 0.72);
      border: 1px solid var(--border-dim);
      padding: 3px 8px;
      border-radius: 4px;
    }
    .hud-overlay-br {
      bottom: 10px;
      right: 12px;
      display: flex;
      gap: 6px;
      pointer-events: auto;
    }

    /* 4-Channel Actuator Telemetry Stack */
    .telemetry-deck {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px;
    }

    .t-card {
      position: relative;
      background: var(--bg-panel);
      border: 1px solid var(--border-dim);
      border-radius: var(--radius);
      padding: 13px 14px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      min-height: 162px;
      transition: border-color 160ms ease;
    }
    .t-card:hover { border-color: var(--border-mid); }
    .t-card::before {
      content: "";
      position: absolute;
      top: 0;
      left: 0;
      width: 3px;
      height: 100%;
      border-radius: var(--radius) 0 0 var(--radius);
      background: var(--accent, var(--cyan));
    }
    .t-card.steer { --accent: var(--cyan); }
    .t-card.thr   { --accent: var(--emerald); }
    .t-card.brk   { --accent: var(--amber); }
    .t-card.bms   { --accent: var(--violet); }

    .t-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 6px;
    }
    .t-title {
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.11em;
      text-transform: uppercase;
      color: var(--text-secondary);
    }
    .can-badge {
      font-family: var(--mono);
      font-size: 9.5px;
      font-weight: 700;
      color: var(--accent);
      background: var(--bg-inset);
      border: 1px solid var(--border-dim);
      padding: 2px 6px;
      border-radius: 4px;
    }

    .t-readout {
      font-family: var(--mono);
      font-size: clamp(22px, 2.1vw, 30px);
      font-weight: 800;
      letter-spacing: -0.03em;
      color: #fff;
      margin: 8px 0 3px;
    }
    .t-sub {
      font-size: 10.5px;
      color: var(--text-muted);
      margin-bottom: 10px;
      line-height: 1.35;
    }

    .gauge-track {
      position: relative;
      height: 7px;
      background: var(--bg-inset);
      border: 1px solid rgba(148, 163, 184, 0.16);
      border-radius: 4px;
      overflow: hidden;
    }
    .gauge-fill {
      height: 100%;
      width: 0%;
      background: linear-gradient(90deg, var(--accent), #fff);
      background-size: 160% 100%;
      transition: width 140ms ease-out;
    }

    .steer-track {
      position: relative;
      height: 8px;
      background: var(--bg-inset);
      border: 1px solid rgba(148, 163, 184, 0.2);
      border-radius: 4px;
      overflow: hidden;
    }
    .steer-center-tick {
      position: absolute;
      top: 0; bottom: 0; left: 50%;
      width: 2px;
      background: rgba(255, 255, 255, 0.65);
      transform: translateX(-50%);
      z-index: 2;
    }
    .steer-fill {
      position: absolute;
      top: 0; bottom: 0; left: 50%;
      width: 0%;
      background: var(--cyan);
      transition: left 130ms ease-out, width 130ms ease-out;
    }

    /* Live Shield Integrity Summary Card spanning bottom of telemetry deck */
    .integrity-card {
      grid-column: 1 / -1;
      background: linear-gradient(135deg, rgba(11, 19, 36, 0.95), rgba(8, 13, 25, 0.98));
      border: 1px solid var(--border-mid);
      border-radius: var(--radius);
      padding: 12px 14px;
      display: grid;
      grid-template-columns: auto 1fr;
      align-items: center;
      gap: 14px;
    }

    .ring-wrap {
      position: relative;
      width: 64px;
      height: 64px;
      display: grid;
      place-items: center;
    }
    .ring-wrap svg { transform: rotate(-90deg); }
    .ring-val {
      position: absolute;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 800;
      color: #fff;
    }
    .integrity-meta {
      display: flex;
      flex-direction: column;
      gap: 5px;
      min-width: 0;
    }
    .integrity-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 700;
      color: var(--text-secondary);
      letter-spacing: 0.08em;
    }
    .integrity-stats {
      display: flex;
      gap: 12px;
      flex-wrap: wrap;
      font-family: var(--mono);
      font-size: 10.5px;
      color: var(--text-muted);
    }
    .integrity-stats strong { color: var(--text-primary); }

    /* ---------- MAIN ANALYTICS + CONTROL GRID ---------- */
    .workspace-grid {
      display: grid;
      grid-template-columns: minmax(0, 1.34fr) minmax(370px, 0.86fr);
      gap: 12px;
    }

    .panel {
      background: var(--bg-panel);
      border: 1px solid var(--border-dim);
      border-radius: var(--radius);
      padding: 15px;
      display: flex;
      flex-direction: column;
      gap: 13px;
    }

    .panel-hdr {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 10px;
      border-bottom: 1px solid var(--border-dim);
      padding-bottom: 10px;
    }
    .panel-hdr h2 {
      font-size: 12.5px;
      font-weight: 800;
      letter-spacing: 0.07em;
      text-transform: uppercase;
      color: var(--text-primary);
    }
    .panel-hdr p {
      font-size: 11px;
      color: var(--text-muted);
      margin-top: 3px;
    }

    .scope-controls {
      display: flex;
      align-items: center;
      gap: 5px;
      flex-wrap: wrap;
    }
    .ch-toggle {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      font-family: var(--mono);
      font-size: 9.5px;
      font-weight: 700;
      padding: 4px 8px;
      border-radius: 4px;
      background: var(--bg-inset);
      border: 1px solid var(--border-dim);
      color: var(--text-muted);
      cursor: pointer;
    }
    .ch-toggle.on { color: #fff; border-color: var(--border-mid); background: rgba(15, 23, 42, 0.9); }
    .swatch { width: 8px; height: 3px; border-radius: 2px; display: inline-block; }

    .scope-frame {
      position: relative;
      background: var(--bg-inset);
      border: 1px solid var(--border-mid);
      border-radius: 7px;
      overflow: hidden;
      touch-action: pan-y;
    }
    #waveCanvas {
      display: block;
      width: 100%;
      height: 220px;
      cursor: crosshair;
    }
    .scope-tooltip {
      position: absolute;
      top: 8px;
      right: 10px;
      font-family: var(--mono);
      font-size: 9.5px;
      color: var(--text-secondary);
      background: rgba(5, 10, 20, 0.88);
      border: 1px solid var(--border-dim);
      padding: 3px 8px;
      border-radius: 4px;
      pointer-events: none;
    }

    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 8px;
    }
    .kpi-box {
      background: var(--bg-inset);
      border: 1px solid var(--border-dim);
      border-radius: 7px;
      padding: 9px 11px;
    }
    .kpi-lbl {
      font-family: var(--mono);
      font-size: 9px;
      font-weight: 700;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      color: var(--text-muted);
    }
    .kpi-val {
      font-family: var(--mono);
      font-size: clamp(14px, 1.45vw, 18px);
      font-weight: 800;
      margin-top: 4px;
      color: var(--text-primary);
    }
    #mOk { color: var(--emerald-bright); }
    #mBlk { color: var(--crimson-bright); }
    #mLat { color: var(--cyan); font-size: clamp(12.5px, 1.25vw, 15.5px); }
    #mFast { color: var(--violet); }

    .sub-analytics {
      display: grid;
      grid-template-columns: 1fr 1.28fr;
      gap: 10px;
    }
    .mini-card {
      background: var(--bg-inset);
      border: 1px solid var(--border-dim);
      border-radius: 7px;
      padding: 11px 12px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 8px;
    }
    .mini-title {
      font-family: var(--mono);
      font-size: 9.5px;
      font-weight: 700;
      letter-spacing: 0.09em;
      text-transform: uppercase;
      color: var(--text-secondary);
      display: flex;
      justify-content: space-between;
      gap: 6px;
    }

    .wcet-bar-wrap {
      position: relative;
      height: 12px;
      background: rgba(148, 163, 184, 0.1);
      border-radius: 4px;
      overflow: hidden;
    }
    .wcet-p99 {
      position: absolute;
      top: 0; bottom: 0; left: 0;
      background: rgba(56, 189, 248, 0.35);
      transition: width 180ms ease;
    }
    .wcet-p50 {
      position: absolute;
      top: 0; bottom: 0; left: 0;
      background: var(--cyan);
      transition: width 180ms ease;
    }

    .vector-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 6px;
    }
    .vec-item {
      background: rgba(15, 23, 42, 0.72);
      border: 1px solid var(--border-dim);
      border-radius: 5px;
      padding: 5px 7px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-family: var(--mono);
      font-size: 9.5px;
    }
    .vec-item span:first-child { color: var(--text-muted); }
    .vec-item strong { color: var(--text-primary); font-weight: 800; }
    .vec-item.has-hits { border-color: rgba(239, 68, 68, 0.45); background: rgba(239, 68, 68, 0.08); }
    .vec-item.has-hits strong { color: var(--crimson-bright); }
    .vec-item.ok-hits strong { color: var(--emerald-bright); }

    .status-strip {
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
      padding-top: 8px;
      border-top: 1px solid var(--border-dim);
      font-family: var(--mono);
      font-size: 10px;
      color: var(--text-secondary);
    }

    /* ---------- HARDWARE-SYNCED CONTROL MATRIX ---------- */
    .ctrl-section { display: flex; flex-direction: column; gap: 6px; }
    .ctrl-label {
      font-family: var(--mono);
      font-size: 9px;
      font-weight: 700;
      letter-spacing: 0.13em;
      text-transform: uppercase;
      color: var(--text-muted);
      display: flex;
      justify-content: space-between;
    }
    .ctrl-pair {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px;
    }

    .hw-btn, .log-link {
      position: relative;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      width: 100%;
      min-height: 44px;
      padding: 8px 11px;
      background: var(--bg-elevated);
      border: 1px solid var(--border-mid);
      border-radius: 7px;
      color: var(--text-secondary);
      font-family: var(--sans);
      font-size: 11.5px;
      font-weight: 600;
      text-align: left;
      text-decoration: none;
      cursor: pointer;
      transition: border-color 140ms, background 140ms, color 140ms, transform 90ms;
    }
    .hw-btn:hover, .log-link:hover {
      border-color: var(--border-hi);
      color: #fff;
      background: #16233b;
    }
    .hw-btn:active, .log-link:active { transform: scale(0.985); }
    .hw-btn:disabled { opacity: 0.5; cursor: wait; }

    .btn-left { display: flex; align-items: center; gap: 8px; min-width: 0; }
    .key-cap {
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 800;
      padding: 3px 6px;
      border-radius: 4px;
      background: var(--bg-inset);
      border: 1px solid var(--border-mid);
      color: var(--cyan);
      flex: 0 0 auto;
    }
    .state-pill {
      font-family: var(--mono);
      font-size: 8.5px;
      font-weight: 800;
      letter-spacing: 0.08em;
      padding: 2px 6px;
      border-radius: 3px;
      background: rgba(100, 116, 139, 0.16);
      color: var(--text-muted);
      flex: 0 0 auto;
    }
    .hw-btn.is-active {
      background: rgba(16, 185, 129, 0.12);
      border-color: rgba(16, 185, 129, 0.58);
      color: #fff;
      box-shadow: inset 0 0 0 1px rgba(16, 185, 129, 0.22);
    }
    .hw-btn.is-active .key-cap {
      background: var(--emerald-dim);
      border-color: rgba(16, 185, 129, 0.5);
      color: var(--emerald-bright);
    }
    .hw-btn.is-active .state-pill {
      background: var(--emerald);
      color: #03150e;
    }
    .hw-btn.rekey-btn .key-cap { color: var(--amber-bright); }
    .hw-btn.reset-btn .key-cap { color: var(--crimson-bright); }
    .log-link .key-cap { color: var(--emerald-bright); }

    .rpc-console {
      margin-top: auto;
      background: var(--bg-inset);
      border: 1px solid var(--border-dim);
      border-left: 3px solid var(--cyan);
      border-radius: 6px;
      padding: 9px 11px;
      font-family: var(--mono);
      font-size: 10.5px;
      color: var(--text-secondary);
      line-height: 1.45;
      word-break: break-word;
    }
    .rpc-console.ok { border-left-color: var(--emerald); color: var(--emerald-bright); }
    .rpc-console.err { border-left-color: var(--crimson); color: var(--crimson-bright); }

    /* ---------- FORENSIC EVENT LOG PANEL ---------- */
    .log-panel {
      background: var(--bg-panel);
      border: 1px solid var(--border-dim);
      border-radius: var(--radius);
      overflow: hidden;
    }
    .log-toolbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      padding: 13px 15px;
      border-bottom: 1px solid var(--border-dim);
    }
    .log-controls {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .log-search {
      background: var(--bg-inset);
      border: 1px solid var(--border-mid);
      border-radius: 5px;
      padding: 6px 10px;
      color: var(--text-primary);
      font-family: var(--mono);
      font-size: 10.5px;
      width: 190px;
      outline: none;
    }
    .log-search:focus { border-color: var(--cyan); }
    .filter-group {
      display: flex;
      align-items: center;
      gap: 5px;
      flex-wrap: wrap;
    }
    .filter-btn {
      font-family: var(--mono);
      font-size: 9.5px;
      font-weight: 700;
      padding: 5px 9px;
      border-radius: 5px;
      background: var(--bg-inset);
      border: 1px solid var(--border-dim);
      color: var(--text-secondary);
      cursor: pointer;
    }
    .filter-btn:hover { border-color: var(--border-mid); color: #fff; }
    .filter-btn.active {
      background: var(--cyan-dim);
      border-color: rgba(56, 189, 248, 0.55);
      color: var(--cyan);
    }

    .table-scroll {
      max-height: 340px;
      overflow: auto;
      -webkit-overflow-scrolling: touch;
    }
    table { width: 100%; border-collapse: collapse; text-align: left; }
    thead { position: sticky; top: 0; z-index: 2; background: #0c1527; }
    th {
      padding: 10px 13px;
      font-family: var(--mono);
      font-size: 9px;
      font-weight: 700;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      color: var(--text-muted);
      border-bottom: 1px solid var(--border-mid);
      white-space: nowrap;
    }
    td {
      padding: 9px 13px;
      font-family: var(--mono);
      font-size: 11px;
      color: #cbd5e1;
      border-bottom: 1px solid rgba(148, 163, 184, 0.07);
      white-space: nowrap;
    }
    tbody tr:hover { background: rgba(56, 189, 248, 0.05); }
    td.reason-col { max-width: 380px; overflow: hidden; text-overflow: ellipsis; }

    .ev-badge {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 9px;
      font-weight: 800;
      letter-spacing: 0.06em;
      border: 1px solid transparent;
    }
    .ev-DROP, .ev-FAILSAFE {
      background: var(--crimson-dim);
      border-color: rgba(239, 68, 68, 0.4);
      color: #fca5a5;
    }
    .ev-IDS_ALERT {
      background: var(--amber-dim);
      border-color: rgba(245, 158, 11, 0.4);
      color: var(--amber-bright);
    }
    .ev-RESYNC_OK, .ev-REKEY_OK {
      background: var(--emerald-dim);
      border-color: rgba(16, 185, 129, 0.4);
      color: var(--emerald-bright);
    }
    .empty-cell {
      text-align: center;
      padding: 26px;
      color: var(--text-muted);
      font-family: var(--sans);
    }

    .foot-bar {
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
      font-family: var(--mono);
      font-size: 10px;
      color: var(--text-muted);
      padding: 2px 4px;
    }

    /* ---------- MOBILE THUMB NAVIGATION DOCK ---------- */
    .mobile-dock {
      display: none;
    }

    @media (max-width: 1180px) {
      .hero-stage { grid-template-columns: 1fr; }
      .telemetry-deck { grid-template-columns: repeat(4, minmax(0, 1fr)); }
      .workspace-grid { grid-template-columns: 1fr; }
    }

    @media (max-width: 860px) {
      .telemetry-deck { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .cmd-bar { grid-template-columns: 1fr; }
      .status-cluster { justify-content: flex-start; }
      .pipeline-bar { grid-template-columns: 1fr; }
      .bus-trace { display: none; }
      .sub-analytics { grid-template-columns: 1fr; }
      .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }

    @media (max-width: 720px) {
      body { padding: 10px 10px calc(var(--dock-h) + 22px); }
      .twin-panel { min-height: 330px; }
      .twin-viewport { min-height: 255px; }
      .log-search { width: 100%; }
      .mobile-dock {
        position: fixed;
        left: 10px;
        right: 10px;
        bottom: max(10px, env(safe-area-inset-bottom));
        height: var(--dock-h);
        z-index: 80;
        display: grid;
        grid-template-columns: repeat(5, 1fr);
        gap: 4px;
        padding: 6px;
        background: rgba(8, 14, 28, 0.92);
        border: 1px solid var(--border-mid);
        border-radius: 14px;
        backdrop-filter: blur(14px);
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.65);
      }
      .dock-btn {
        position: relative;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        gap: 2px;
        background: transparent;
        border: 1px solid transparent;
        border-radius: 9px;
        color: var(--text-secondary);
        font-family: var(--mono);
        font-size: 9px;
        font-weight: 700;
        letter-spacing: 0.05em;
        text-decoration: none;
        cursor: pointer;
      }
      .dock-btn:active, .dock-btn.active {
        background: var(--cyan-dim);
        border-color: rgba(56, 189, 248, 0.35);
        color: var(--cyan);
      }
      .dock-badge {
        position: absolute;
        top: 4px;
        right: 8px;
        min-width: 16px;
        height: 16px;
        padding: 0 4px;
        border-radius: 99px;
        background: var(--crimson);
        color: #fff;
        font-size: 9px;
        font-weight: 800;
        display: none;
        place-items: center;
      }
      .dock-badge.show { display: grid; }
    }

    @media (max-width: 480px) {
      .telemetry-deck { grid-template-columns: 1fr; }
      .ctrl-pair { grid-template-columns: 1fr; }
      .t-card { min-height: 128px; }
    }
  </style>
</head>
<body>
  <div class="workstation">
    <!-- TOP COMMAND BAR -->
    <header class="cmd-bar">
      <div class="brand-cluster">
        <div class="hex-shield" aria-hidden="true">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 2L20 6.5V12.5C20 17.5 16.5 21 12 22.5C7.5 21 4 17.5 4 12.5V6.5L12 2Z"/>
            <path d="M9 12L11 14L15.5 9.5"/>
          </svg>
        </div>
        <div>
          <div class="sys-kicker">AUTOSAR SECOC // HARDWARE-IN-THE-LOOP GATEWAY</div>
          <div class="sys-title">
            AEGISBUS TELEMETRY COMMAND
            <span class="rev-pill">UNO Q // 3D-HIL</span>
          </div>
          <div class="sys-sub">Real-time CAN-2.0 authentication, replay defense, and deterministic actuator gating</div>
        </div>
      </div>

      <div class="status-cluster">
        <button type="button" class="audio-btn" id="audioBtn" title="Toggle acoustic/haptic intrusion alerts">
          <span id="audioLbl">SFX: OFF</span>
        </button>
        <div class="link-badge" id="connBadge">
          <span class="led"></span>
          <span id="connText">BRIDGE: SYNCING</span>
        </div>
        <div class="threat-state" id="threatBadge" role="status" aria-live="polite">
          <span class="led"></span>
          <span id="threatText">BOOTING SYSTEM</span>
        </div>
      </div>
    </header>

    <!-- DUAL-PROCESSOR PIPELINE TOPOLOGY -->
    <section class="pipeline-bar" aria-label="Dual-Processor Hardware Architecture">
      <div class="node-box">
        <div class="node-meta">
          <div class="node-role">MCU // REAL-TIME SECURITY DOMAIN</div>
          <div class="node-name">STM32U585 · Zephyr RTOS</div>
        </div>
        <span class="node-chip" id="chipCrypto">HW-AES / TRNG</span>
      </div>

      <div class="bus-trace" id="trace1"></div>

      <div class="node-box">
        <div class="node-meta">
          <div class="node-role">INTER-PROCESSOR IPC</div>
          <div class="node-name">RouterBridge Native RPC</div>
        </div>
        <span class="node-chip" id="chipEpoch">EPOCH #1</span>
      </div>

      <div class="bus-trace" id="trace2"></div>

      <div class="node-box">
        <div class="node-meta">
          <div class="node-role">HOST SOC // TELEMETRY & FORENSICS</div>
          <div class="node-name">Qualcomm Debian Linux</div>
        </div>
        <span class="node-chip" id="chipProfile">AUTOSAR P1</span>
      </div>
    </section>

    <!-- HERO STAGE: 3D/4D DIGITAL TWIN + ACTUATOR TELEMETRY -->
    <section class="hero-stage" id="secTwin">
      <div class="twin-panel">
        <div class="twin-toolbar">
          <div class="twin-title-wrap">
            <h2>Live Cyber-Physical Vehicle Twin</h2>
            <span id="twinSub">Drag to orbit · Wheel/Pinch to zoom · Real-time CAN-2.0 actuator & SecOC shield</span>
          </div>
          <div class="cam-controls">
            <button type="button" class="pill-btn active" id="modeTwin">3D TWIN</button>
            <button type="button" class="pill-btn mode-4d" id="mode4d">4D TERRAIN</button>
            <button type="button" class="pill-btn" data-cam="iso">ISO</button>
            <button type="button" class="pill-btn" data-cam="top">TOP</button>
            <button type="button" class="pill-btn" data-cam="front">FRONT</button>
            <button type="button" class="pill-btn" data-cam="axle">AXLE</button>
            <button type="button" class="pill-btn active" id="autoOrbitBtn">ORBIT</button>
          </div>
        </div>

        <div class="twin-viewport" id="twinViewport">
          <canvas id="twinCanvas" role="img" aria-label="Interactive 3D vehicle chassis and SecOC defense shield"></canvas>
          <div class="hud-overlay-tl">
            <div class="hud-tag">SHIELD: <strong id="hudShield">STANDBY</strong></div>
            <div class="hud-tag">STREAM: <strong id="hudHz">0.0 Hz</strong> · <strong id="hudTransport">SSE</strong></div>
          </div>
          <div class="hud-overlay-bl" id="hudCamInfo">AZ 35° · EL 24° · DRAG TO ORBIT</div>
          <div class="hud-overlay-br">
            <button type="button" class="pill-btn" id="zoomOutBtn" aria-label="Zoom out">-</button>
            <button type="button" class="pill-btn" id="zoomInBtn" aria-label="Zoom in">+</button>
          </div>
        </div>
      </div>

      <!-- 4-CHANNEL ACTUATOR & BMS TELEMETRY + INTEGRITY RING -->
      <div class="telemetry-deck" id="secTelem" aria-label="Authenticated Vehicle Telemetry">
        <article class="t-card steer">
          <div class="t-head">
            <span class="t-title">Steering Angle</span>
            <span class="can-badge">ID 0x100</span>
          </div>
          <div class="t-readout" id="vSteer">0.0°</div>
          <div class="t-sub">Per-ID isolated key · Center-zero deflection</div>
          <div class="steer-track" role="progressbar" aria-label="Steering angle">
            <div class="steer-center-tick"></div>
            <div class="steer-fill" id="bSteer"></div>
          </div>
        </article>

        <article class="t-card thr">
          <div class="t-head">
            <span class="t-title">Throttle Command</span>
            <span class="can-badge">ID 0x101</span>
          </div>
          <div class="t-readout" id="vThr">0.0%</div>
          <div class="t-sub">Hardware PWM output · Uno Q Pin D6</div>
          <div class="gauge-track" role="progressbar" aria-label="Throttle duty cycle">
            <div class="gauge-fill" id="bThr"></div>
          </div>
        </article>

        <article class="t-card brk">
          <div class="t-head">
            <span class="t-title">Brake Pressure</span>
            <span class="can-badge">ID 0x102</span>
          </div>
          <div class="t-readout" id="vBrk">0.0 bar</div>
          <div class="t-sub">Cross-channel SecOC protected</div>
          <div class="gauge-track" role="progressbar" aria-label="Brake pressure">
            <div class="gauge-fill" id="bBrk"></div>
          </div>
        </article>

        <article class="t-card bms">
          <div class="t-head">
            <span class="t-title">Traction BMS</span>
            <span class="can-badge">ID 0x110</span>
          </div>
          <div class="t-readout" id="vBms">48.0 V</div>
          <div class="t-sub" id="vTemp">Temp: 31 °C · Bus Load: 0.0%</div>
          <div class="gauge-track" role="progressbar" aria-label="CAN bus utilization">
            <div class="gauge-fill" id="bBus"></div>
          </div>
        </article>

        <article class="integrity-card">
          <div class="ring-wrap">
            <svg width="64" height="64" viewBox="0 0 64 64">
              <circle cx="32" cy="32" r="26" fill="none" stroke="rgba(148,163,184,0.16)" stroke-width="5"/>
              <circle id="ringArc" cx="32" cy="32" r="26" fill="none" stroke="#10b981" stroke-width="5"
                stroke-linecap="round" stroke-dasharray="163.36" stroke-dashoffset="0"/>
            </svg>
            <span class="ring-val" id="ringPct">100%</span>
          </div>
          <div class="integrity-meta">
            <div class="integrity-top">
              <span>BUS AUTHENTICITY RATIO</span>
              <span id="ringLabel">NOMINAL</span>
            </div>
            <div class="integrity-stats">
              <span>VERIFIED: <strong id="intOk">0</strong></span>
              <span>DROPPED: <strong id="intBlk">0</strong></span>
              <span>WCET p99: <strong id="intP99">0.00 µs</strong></span>
            </div>
          </div>
        </article>
      </div>
    </section>

    <!-- MULTI-TRACE OSCILLOSCOPE + HARDWARE CONTROL MATRIX -->
    <div class="workspace-grid">
      <section class="panel" id="secScope" aria-labelledby="scopeHeading">
        <div class="panel-hdr">
          <div>
            <h2 id="scopeHeading">Multi-Trace DSO & Silicon Timing</h2>
            <p>Touch or hover plot to scrub · Vertical markers indicate blocked attacks & auth events</p>
          </div>
          <div class="scope-controls">
            <button type="button" class="ch-toggle on" data-ch="thr"><span class="swatch" style="background:#34d399"></span>THR</button>
            <button type="button" class="ch-toggle on" data-ch="brk"><span class="swatch" style="background:#f59e0b"></span>BRK</button>
            <button type="button" class="ch-toggle on" data-ch="steer"><span class="swatch" style="background:#38bdf8"></span>STR</button>
            <button type="button" class="ch-toggle on" data-ch="p99"><span class="swatch" style="background:#a78bfa"></span>p99</button>
            <button type="button" class="pill-btn" id="holdScopeBtn">HOLD</button>
          </div>
        </div>

        <div class="scope-frame">
          <canvas id="waveCanvas" role="img" aria-label="Real-time multi-channel actuator and WCET oscilloscope"></canvas>
          <div class="scope-tooltip" id="scopeCursor">SAMPLE STREAM: LIVE</div>
        </div>

        <div class="kpi-grid">
          <div class="kpi-box">
            <div class="kpi-lbl">Verified Frames</div>
            <div class="kpi-val" id="mOk">0</div>
          </div>
          <div class="kpi-box">
            <div class="kpi-lbl">Blocked Frames</div>
            <div class="kpi-val" id="mBlk">0</div>
          </div>
          <div class="kpi-box">
            <div class="kpi-lbl">p50 / p99 WCET</div>
            <div class="kpi-val" id="mLat">0.00 / 0.00 µs</div>
          </div>
          <div class="kpi-box">
            <div class="kpi-lbl">Fast-Path Hit</div>
            <div class="kpi-val" id="mFast">0.00 µs</div>
          </div>
        </div>

        <div class="sub-analytics">
          <div class="mini-card">
            <div class="mini-title">
              <span>WCET Budget (50 µs Frame)</span>
              <span id="wcetPct">0%</span>
            </div>
            <div class="wcet-bar-wrap" title="Solid: p50 median | Translucent: p99 worst-case">
              <div class="wcet-p99" id="barP99" style="width:0%"></div>
              <div class="wcet-p50" id="barP50" style="width:0%"></div>
            </div>
            <div class="mini-title" style="color:var(--text-muted);font-size:8.5px">
              <span>SOLID: p50 MEDIAN</span>
              <span>SHADED: p99 TAIL</span>
            </div>
          </div>

          <div class="mini-card">
            <div class="mini-title">
              <span>Intrusion & Defense Vectors</span>
              <span id="floodBadge">IDS FLOOD: 0</span>
            </div>
            <div class="vector-grid">
              <div class="vec-item" id="vecRep"><span>REPLAY</span><strong id="cRep">0</strong></div>
              <div class="vec-item" id="vecMac"><span>BAD MAC</span><strong id="cMac">0</strong></div>
              <div class="vec-item" id="vecWin"><span>WINDOW</span><strong id="cWin">0</strong></div>
              <div class="vec-item" id="vecUid"><span>BAD ID</span><strong id="cUid">0</strong></div>
              <div class="vec-item ok-hits"><span>RESYNC</span><strong id="cResync">0</strong></div>
              <div class="vec-item ok-hits"><span>REKEYS</span><strong id="cRekey">0</strong></div>
            </div>
          </div>
        </div>

        <div class="status-strip">
          <span id="mMode">Awaiting STM32U585 telemetry frame...</span>
          <span id="mBus">Bus Load: 0.0% · Flood IDS: 0 · Resyncs: 0</span>
        </div>
      </section>

      <!-- HARDWARE CONTROL MATRIX -->
      <section class="panel" id="secCtrl" aria-labelledby="ctrlHeading">
        <div class="panel-hdr">
          <div>
            <h2 id="ctrlHeading">Gateway Control Matrix</h2>
            <p>State-synced RouterBridge RPC · Hotkeys: H, W, K, 1, 3, A, R, Z</p>
          </div>
        </div>

        <div class="ctrl-section">
          <div class="ctrl-label"><span>01 // Cryptographic Engine</span><span>AES-128 CMAC</span></div>
          <div class="ctrl-pair">
            <button type="button" class="hw-btn" id="btnH" data-command="H" data-label="STM32U585 Hardware AES">
              <span class="btn-left"><span class="key-cap">H</span><span>STM32 HW-AES</span></span>
              <span class="state-pill" id="stH">OFF</span>
            </button>
            <button type="button" class="hw-btn" id="btnW" data-command="W" data-label="Portable Software AES-128">
              <span class="btn-left"><span class="key-cap">W</span><span>Portable SW-AES</span></span>
              <span class="state-pill" id="stW">OFF</span>
            </button>
          </div>
        </div>

        <div class="ctrl-section">
          <div class="ctrl-label"><span>02 // AUTOSAR SecOC Truncation Profile</span><span>FV / MAC SPLIT</span></div>
          <div class="ctrl-pair">
            <button type="button" class="hw-btn" id="btn1" data-command="1" data-label="AUTOSAR Profile 1 (8b FV / 24b MAC)">
              <span class="btn-left"><span class="key-cap">1</span><span>Profile 1 (8b/24b)</span></span>
              <span class="state-pill" id="st1">OFF</span>
            </button>
            <button type="button" class="hw-btn" id="btn3" data-command="3" data-label="AUTOSAR Profile 3 (4b FV / 28b MAC)">
              <span class="btn-left"><span class="key-cap">3</span><span>Profile 3 (4b/28b)</span></span>
              <span class="state-pill" id="st3">OFF</span>
            </button>
          </div>
        </div>

        <div class="ctrl-section">
          <div class="ctrl-label"><span>03 // Zephyr Execution Determinism</span><span>JITTER CONTROL</span></div>
          <div class="ctrl-pair">
            <button type="button" class="hw-btn" id="btnA" data-command="A" data-label="Atomic IRQ-Lock Mode">
              <span class="btn-left"><span class="key-cap">A</span><span>Atomic IRQ-Lock</span></span>
              <span class="state-pill" id="stA">OFF</span>
            </button>
            <button type="button" class="hw-btn" id="btnR" data-command="R" data-label="Preemptible RTOS Mode">
              <span class="btn-left"><span class="key-cap">R</span><span>Preemptible RTOS</span></span>
              <span class="state-pill" id="stR">OFF</span>
            </button>
          </div>
        </div>

        <div class="ctrl-section">
          <div class="ctrl-label"><span>04 // Key Management & Forensics</span><span>HW TRNG / JSONL</span></div>
          <div class="ctrl-pair">
            <button type="button" class="hw-btn rekey-btn" data-command="K" data-label="Rotate Session Keys (HW TRNG)">
              <span class="btn-left"><span class="key-cap">K</span><span>Rotate Keys (TRNG)</span></span>
              <span class="state-pill">EXEC</span>
            </button>
            <button type="button" class="hw-btn reset-btn" data-command="z" data-label="Reset Security Counters">
              <span class="btn-left"><span class="key-cap">Z</span><span>Reset Counters</span></span>
              <span class="state-pill">CLR</span>
            </button>
          </div>
          <a class="log-link" href="/api/download_log">
            <span class="btn-left"><span class="key-cap">DL</span><span>Export Onboard Forensic Log (.jsonl)</span></span>
            <span class="state-pill">GET</span>
          </a>
        </div>

        <div class="rpc-console" id="cmdStatus" role="status" aria-live="polite">
          [READY] RouterBridge command channel armed.
        </div>
      </section>
    </div>

    <!-- FORENSIC EVENT STREAM -->
    <section class="log-panel" id="secLogs" aria-labelledby="logHeading">
      <div class="log-toolbar">
        <div>
          <h2 id="logHeading" style="font-size:12.5px;font-weight:800;letter-spacing:0.07em;text-transform:uppercase;">
            Forensic Security Event Log
          </h2>
          <p style="font-size:10.5px;color:var(--text-muted);margin-top:2px;" id="logHdr">
            0 events persisted to /home/arduino/aegis_forensic_events.jsonl
          </p>
        </div>

        <div class="log-controls">
          <input type="search" id="logSearch" class="log-search" placeholder="Search ID, channel, reason...">
          <div class="filter-group" role="group" aria-label="Filter forensic events">
            <button type="button" class="filter-btn active" data-filter="ALL">ALL</button>
            <button type="button" class="filter-btn" data-filter="DROP">DROPS</button>
            <button type="button" class="filter-btn" data-filter="IDS_ALERT">IDS</button>
            <button type="button" class="filter-btn" data-filter="AUTH">AUTH</button>
            <button type="button" class="filter-btn" data-filter="FAILSAFE">FAILSAFE</button>
          </div>
        </div>
      </div>

      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Classification</th>
              <th>CAN ID</th>
              <th>Channel</th>
              <th>Diagnostic Reason</th>
              <th>Verify (µs)</th>
              <th>FV / Delta</th>
            </tr>
          </thead>
          <tbody id="evBody">
            <tr><td colspan="7" class="empty-cell">Awaiting forensic telemetry events from STM32U585...</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <footer class="foot-bar">
      <span>AEGISBUS-SECOC // STM32U585 + QUALCOMM UNO Q DUAL-SOC</span>
      <span id="lastUpdated">SYNC PENDING</span>
    </footer>
  </div>

  <!-- MOBILE QUICK-JUMP DOCK -->
  <nav class="mobile-dock" aria-label="Quick navigation">
    <a class="dock-btn active" href="#secTwin"><span>3D</span><span>TWIN</span></a>
    <a class="dock-btn" href="#secTelem"><span>CAN</span><span>TELEM</span></a>
    <a class="dock-btn" href="#secScope"><span>DSO</span><span>SCOPE</span></a>
    <a class="dock-btn" href="#secCtrl"><span>RPC</span><span>CTRL</span></a>
    <a class="dock-btn" href="#secLogs"><span>LOG</span><span>EVENTS</span><span class="dock-badge" id="dockLogBadge">0</span></a>
  </nav>

  <script>
    'use strict';

    const POLL_MS = 300;
    const STATE_TIMEOUT_MS = 2500;
    const CMD_TIMEOUT_MS = 5000;

    const el = {
      connBadge: document.getElementById('connBadge'),
      connText: document.getElementById('connText'),
      threatBadge: document.getElementById('threatBadge'),
      threatText: document.getElementById('threatText'),
      audioBtn: document.getElementById('audioBtn'),
      audioLbl: document.getElementById('audioLbl'),
      chipCrypto: document.getElementById('chipCrypto'),
      chipEpoch: document.getElementById('chipEpoch'),
      chipProfile: document.getElementById('chipProfile'),
      trace1: document.getElementById('trace1'),
      trace2: document.getElementById('trace2'),
      hudShield: document.getElementById('hudShield'),
      hudHz: document.getElementById('hudHz'),
      hudTransport: document.getElementById('hudTransport'),
      hudCamInfo: document.getElementById('hudCamInfo'),
      twinViewport: document.getElementById('twinViewport'),
      twinCanvas: document.getElementById('twinCanvas'),
      twinSub: document.getElementById('twinSub'),
      modeTwin: document.getElementById('modeTwin'),
      mode4d: document.getElementById('mode4d'),
      autoOrbitBtn: document.getElementById('autoOrbitBtn'),
      zoomInBtn: document.getElementById('zoomInBtn'),
      zoomOutBtn: document.getElementById('zoomOutBtn'),
      vSteer: document.getElementById('vSteer'),
      vThr: document.getElementById('vThr'),
      vBrk: document.getElementById('vBrk'),
      vBms: document.getElementById('vBms'),
      vTemp: document.getElementById('vTemp'),
      bSteer: document.getElementById('bSteer'),
      bThr: document.getElementById('bThr'),
      bBrk: document.getElementById('bBrk'),
      bBus: document.getElementById('bBus'),
      ringArc: document.getElementById('ringArc'),
      ringPct: document.getElementById('ringPct'),
      ringLabel: document.getElementById('ringLabel'),
      intOk: document.getElementById('intOk'),
      intBlk: document.getElementById('intBlk'),
      intP99: document.getElementById('intP99'),
      mOk: document.getElementById('mOk'),
      mBlk: document.getElementById('mBlk'),
      mLat: document.getElementById('mLat'),
      mFast: document.getElementById('mFast'),
      wcetPct: document.getElementById('wcetPct'),
      barP50: document.getElementById('barP50'),
      barP99: document.getElementById('barP99'),
      floodBadge: document.getElementById('floodBadge'),
      vecRep: document.getElementById('vecRep'),
      vecMac: document.getElementById('vecMac'),
      vecWin: document.getElementById('vecWin'),
      vecUid: document.getElementById('vecUid'),
      cRep: document.getElementById('cRep'),
      cMac: document.getElementById('cMac'),
      cWin: document.getElementById('cWin'),
      cUid: document.getElementById('cUid'),
      cResync: document.getElementById('cResync'),
      cRekey: document.getElementById('cRekey'),
      mMode: document.getElementById('mMode'),
      mBus: document.getElementById('mBus'),
      btnH: document.getElementById('btnH'),
      btnW: document.getElementById('btnW'),
      btn1: document.getElementById('btn1'),
      btn3: document.getElementById('btn3'),
      btnA: document.getElementById('btnA'),
      btnR: document.getElementById('btnR'),
      stH: document.getElementById('stH'),
      stW: document.getElementById('stW'),
      st1: document.getElementById('st1'),
      st3: document.getElementById('st3'),
      stA: document.getElementById('stA'),
      stR: document.getElementById('stR'),
      cmdStatus: document.getElementById('cmdStatus'),
      logHdr: document.getElementById('logHdr'),
      logSearch: document.getElementById('logSearch'),
      evBody: document.getElementById('evBody'),
      dockLogBadge: document.getElementById('dockLogBadge'),
      lastUpdated: document.getElementById('lastUpdated'),
      waveCanvas: document.getElementById('waveCanvas'),
      scopeCursor: document.getElementById('scopeCursor'),
      holdScopeBtn: document.getElementById('holdScopeBtn')
    };

    // Live shared telemetry state
    const sim = {
      steer: 0, targetSteer: 0,
      thr: 0, targetThr: 0,
      brk: 0, targetBrk: 0,
      volt: 48.0, temp: 31, bus: 0, p99: 0,
      threat: 'BOOTING',
      okCount: 0, blkCount: 0, lastLogCount: 0,
      wheelSpin: 0, roadOffset: 0,
      shieldHits: [], // {x, y, z, age, color}
      busPulses: [],  // {t, lane, color}
      hostiles: []    // {sx, sy, sz, tx, ty, tz, t}
    };

    let hist = { thr: [], brk: [], steer: [], p99: [], marks: [] };
    let frozenHist = null;
    let scopeHold = false;
    let channels = { thr: true, brk: true, steer: true, p99: true };
    let latestEvents = [];
    let activeFilter = 'ALL';
    let searchQuery = '';
    let hoverIdx = -1;
    let cmdBusy = false;
    let scopeW = 0, scopeH = 0;
    let twinW = 0, twinH = 0;

    // Optional acoustic / haptic alert engine
    let audioEnabled = false;
    let audioCtx = null;

    function triggerAlertFx(kind) {
      if (navigator.vibrate && audioEnabled) {
        navigator.vibrate(kind === 'FAILSAFE' ? [90, 40, 90] : [45]);
      }
      if (!audioEnabled) return;
      try {
        if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
        if (audioCtx.state === 'suspended') audioCtx.resume();
        const now = audioCtx.currentTime;
        const osc = audioCtx.createOscillator();
        const gain = audioCtx.createGain();
        osc.type = kind === 'AUTH' ? 'sine' : 'sawtooth';
        const f0 = kind === 'AUTH' ? 880 : (kind === 'FAILSAFE' ? 220 : 520);
        const f1 = kind === 'AUTH' ? 1320 : (kind === 'FAILSAFE' ? 140 : 210);
        osc.frequency.setValueAtTime(f0, now);
        osc.frequency.exponentialRampToValueAtTime(f1, now + 0.12);
        gain.gain.setValueAtTime(0.06, now);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.14);
        osc.connect(gain);
        gain.connect(audioCtx.destination);
        osc.start(now);
        osc.stop(now + 0.15);
      } catch (_) {}
    }

    el.audioBtn.addEventListener('click', () => {
      audioEnabled = !audioEnabled;
      el.audioBtn.classList.toggle('armed', audioEnabled);
      el.audioLbl.textContent = audioEnabled ? 'SFX: ON' : 'SFX: OFF';
      if (audioEnabled) triggerAlertFx('AUTH');
    });

    const num = (v, fb = 0) => {
      if (v === null || v === undefined || v === '') return fb;
      const n = Number(v);
      return Number.isFinite(n) ? n : fb;
    };
    const clamp = (v, min, max) => Math.min(max, Math.max(min, v));

    function spawnShieldImpact(color) {
      const ang = Math.random() * Math.PI * 2;
      const elev = (Math.random() * 0.5 + 0.15) * Math.PI * 0.5;
      const tx = Math.cos(ang) * Math.cos(elev) * 1.45;
      const ty = 0.55 + Math.sin(elev) * 0.95;
      const tz = Math.sin(ang) * Math.cos(elev) * 2.55;
      sim.hostiles.push({
        sx: tx * 2.35, sy: ty + 1.4, sz: tz * 2.35,
        tx, ty, tz, t: 0, color
      });
      if (sim.hostiles.length > 18) sim.hostiles.shift();
    }

    // =========================================================================
    // 3D VEHICLE DIGITAL TWIN & 4D TIME-DEPTH TELEMETRY ENGINE (ZERO-DEP 60FPS)
    // =========================================================================
    const cam = {
      az: 0.62, targetAz: 0.62,
      el: 0.36, targetEl: 0.36,
      dist: 6.4, targetDist: 6.4,
      autoOrbit: true,
      mode: 'twin', // 'twin' | '4d'
      dragging: false,
      lastX: 0, lastY: 0,
      pinchDist: 0
    };

    function setCamPreset(name) {
      cam.autoOrbit = false;
      el.autoOrbitBtn.classList.remove('active');
      if (name === 'iso')   { cam.targetAz = 0.62; cam.targetEl = 0.36; cam.targetDist = 6.4; }
      if (name === 'top')   { cam.targetAz = 0.0;  cam.targetEl = 1.42; cam.targetDist = 6.9; }
      if (name === 'front') { cam.targetAz = 0.0;  cam.targetEl = 0.18; cam.targetDist = 5.4; }
      if (name === 'axle')  { cam.targetAz = 1.15; cam.targetEl = 0.14; cam.targetDist = 4.6; }
    }

    document.querySelectorAll('[data-cam]').forEach((b) => {
      b.addEventListener('click', () => setCamPreset(b.dataset.cam));
    });

    el.autoOrbitBtn.addEventListener('click', () => {
      cam.autoOrbit = !cam.autoOrbit;
      el.autoOrbitBtn.classList.toggle('active', cam.autoOrbit);
    });

    el.modeTwin.addEventListener('click', () => {
      cam.mode = 'twin';
      el.modeTwin.classList.add('active');
      el.mode4d.classList.remove('active');
      el.twinSub.textContent = 'Drag to orbit · Wheel/Pinch to zoom · Real-time CAN-2.0 actuator & SecOC shield';
    });

    el.mode4d.addEventListener('click', () => {
      cam.mode = '4d';
      el.mode4d.classList.add('active');
      el.modeTwin.classList.remove('active');
      el.twinSub.textContent = '4D Time-Depth Waterfall · Z-axis = 90-sample history · Crimson pillars = blocked intrusions';
    });

    el.zoomInBtn.addEventListener('click', () => { cam.targetDist = clamp(cam.targetDist - 0.7, 3.6, 10.5); });
    el.zoomOutBtn.addEventListener('click', () => { cam.targetDist = clamp(cam.targetDist + 0.7, 3.6, 10.5); });

    // Unified Pointer + Pinch Zoom controls on 3D Canvas
    const activePointers = new Map();
    el.twinViewport.addEventListener('pointerdown', (e) => {
      if (e.target.closest('button')) return;
      el.twinViewport.setPointerCapture(e.pointerId);
      activePointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (activePointers.size === 1) {
        cam.dragging = true;
        cam.lastX = e.clientX;
        cam.lastY = e.clientY;
        cam.autoOrbit = false;
        el.autoOrbitBtn.classList.remove('active');
      } else if (activePointers.size === 2) {
        const pts = Array.from(activePointers.values());
        cam.pinchDist = Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y);
      }
    });

    el.twinViewport.addEventListener('pointermove', (e) => {
      if (!activePointers.has(e.pointerId)) return;
      activePointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (activePointers.size === 2) {
        const pts = Array.from(activePointers.values());
        const d = Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y);
        if (cam.pinchDist > 0) {
          cam.targetDist = clamp(cam.targetDist - (d - cam.pinchDist) * 0.015, 3.6, 10.5);
        }
        cam.pinchDist = d;
      } else if (cam.dragging) {
        const dx = e.clientX - cam.lastX;
        const dy = e.clientY - cam.lastY;
        cam.lastX = e.clientX;
        cam.lastY = e.clientY;
        cam.targetAz -= dx * 0.0085;
        cam.targetEl = clamp(cam.targetEl + dy * 0.007, 0.08, 1.48);
      }
    });

    const releasePointer = (e) => {
      activePointers.delete(e.pointerId);
      if (activePointers.size < 2) cam.pinchDist = 0;
      if (activePointers.size === 0) cam.dragging = false;
    };
    el.twinViewport.addEventListener('pointerup', releasePointer);
    el.twinViewport.addEventListener('pointercancel', releasePointer);

    el.twinViewport.addEventListener('wheel', (e) => {
      e.preventDefault();
      cam.targetDist = clamp(cam.targetDist + e.deltaY * 0.0035, 3.6, 10.5);
    }, { passive: false });

    function project3D(x, y, z, cAz, sAz, cEl, sEl, fov, cx, cy, dist) {
      // Shift target vertically so chassis sits centered
      const ty = y - 0.45;
      // Rotate around Y (azimuth)
      const rx = x * cAz - z * sAz;
      const rz = x * sAz + z * cAz;
      // Rotate around X (elevation)
      const ry = ty * cEl - rz * sEl;
      const fz = ty * sEl + rz * cEl + dist;
      if (fz < 0.35) return null;
      const scale = fov / fz;
      return { x: cx + rx * scale, y: cy - ry * scale, z: fz, s: scale };
    }

    function draw3DLine(ctx, p1, p2, color, width = 1.2) {
      if (!p1 || !p2) return;
      ctx.beginPath();
      ctx.moveTo(p1.x, p1.y);
      ctx.lineTo(p2.x, p2.y);
      ctx.strokeStyle = color;
      ctx.lineWidth = width;
      ctx.stroke();
    }

    function draw3DPoly(ctx, pts, stroke, fill, width = 1.2) {
      if (pts.some((p) => !p)) return;
      ctx.beginPath();
      ctx.moveTo(pts[0].x, pts[0].y);
      for (let i = 1; i < pts.length; i++) ctx.lineTo(pts[i].x, pts[i].y);
      ctx.closePath();
      if (fill) { ctx.fillStyle = fill; ctx.fill(); }
      if (stroke) { ctx.strokeStyle = stroke; ctx.lineWidth = width; ctx.stroke(); }
    }

    function drawWheel(ctx, proj, wx, wy, wz, steerRad, spinRad, brkIntensity, isFront) {
      const R = 0.35;
      const halfW = 0.13;
      const segs = 14;
      const cS = Math.cos(steerRad);
      const sS = Math.sin(steerRad);

      const xform = (lx, ly, lz) => {
        const rx = lx * cS + lz * sS;
        const rz = -lx * sS + lz * cS;
        return proj(wx + rx, wy + ly, wz + rz);
      };

      const outerPts = [];
      const innerPts = [];
      for (let i = 0; i < segs; i++) {
        const a = (i / segs) * Math.PI * 2 + spinRad;
        const cy = Math.cos(a) * R;
        const cz = Math.sin(a) * R;
        outerPts.push(xform(wx > 0 ? halfW : -halfW, cy, cz));
        innerPts.push(xform(wx > 0 ? -halfW : halfW, cy, cz));
      }

      const rimCol = isFront ? 'rgba(56, 189, 248, 0.85)' : 'rgba(52, 211, 153, 0.8)';
      draw3DPoly(ctx, innerPts, 'rgba(148,163,184,0.28)', 'rgba(8,14,26,0.55)', 1);
      draw3DPoly(ctx, outerPts, rimCol, 'rgba(12,22,40,0.42)', 1.5);

      // Tread crossbars
      for (let i = 0; i < segs; i += 2) {
        draw3DLine(ctx, outerPts[i], innerPts[i], 'rgba(148,163,184,0.2)', 0.9);
      }

      // Rotating spokes
      const hubO = xform(wx > 0 ? halfW * 0.7 : -halfW * 0.7, 0, 0);
      for (let i = 0; i < 6; i++) {
        const a = (i / 6) * Math.PI * 2 + spinRad;
        const p = xform(wx > 0 ? halfW : -halfW, Math.cos(a) * R * 0.88, Math.sin(a) * R * 0.88);
        draw3DLine(ctx, hubO, p, isFront ? 'rgba(56,189,248,0.55)' : 'rgba(52,211,153,0.48)', 1.1);
      }

      // Thermal brake disc inside wheel
      if (brkIntensity > 0.03) {
        const discPts = [];
        const dR = 0.21;
        for (let i = 0; i < 10; i++) {
          const a = (i / 10) * Math.PI * 2;
          discPts.push(xform(0, Math.cos(a) * dR, Math.sin(a) * dR));
        }
        const rC = Math.round(235 + 20 * brkIntensity);
        const gC = Math.round(160 - 115 * brkIntensity);
        const bC = Math.round(25);
        draw3DPoly(
          ctx, discPts,
          `rgba(${rC},${gC},${bC},${0.45 + brkIntensity * 0.55})`,
          `rgba(${rC},${gC},${bC},${0.16 + brkIntensity * 0.42})`,
          1.6
        );
      }
    }

    function render3DTwin(ctx, W, H, dt, nowSec) {
      const cAz = Math.cos(cam.az), sAz = Math.sin(cam.az);
      const cEl = Math.cos(cam.el), sEl = Math.sin(cam.el);
      const fov = Math.min(W, H) * 1.15;
      const cx = W * 0.5, cy = H * 0.54;
      const proj = (x, y, z) => project3D(x, y, z, cAz, sAz, cEl, sEl, fov, cx, cy, cam.dist);

      // 1. Moving ground perspective grid
      const gridLim = 4.2;
      const step = 0.7;
      for (let gx = -gridLim; gx <= gridLim + 0.01; gx += step) {
        draw3DLine(ctx, proj(gx, 0, -gridLim), proj(gx, 0, gridLim), 'rgba(56, 189, 248, 0.09)', 1);
      }
      const zOff = (sim.roadOffset % step);
      for (let gz = -gridLim; gz <= gridLim + 0.01; gz += step) {
        const z = gz - zOff;
        if (z < -gridLim || z > gridLim) continue;
        draw3DLine(ctx, proj(-gridLim, 0, z), proj(gridLim, 0, z), 'rgba(56, 189, 248, 0.09)', 1);
      }

      // 2. Traction BMS Battery Pack (Underbody Floor Array)
      const tempNorm = clamp((sim.temp - 25) / 45, 0, 1);
      const bmsR = Math.round(135 + tempNorm * 115);
      const bmsG = Math.round(120 - tempNorm * 65);
      const bmsB = Math.round(250 - tempNorm * 195);
      const bmsStroke = `rgba(${bmsR},${bmsG},${bmsB},0.75)`;
      const bmsFill = `rgba(${bmsR},${bmsG},${bmsB},0.18)`;

      for (let row = 0; row < 4; row++) {
        const z0 = -0.78 + row * 0.39;
        const z1 = z0 + 0.31;
        for (const side of [-1, 1]) {
          const x0 = side * 0.07;
          const x1 = side * 0.44;
          const cell = [proj(x0, 0.25, z0), proj(x1, 0.25, z0), proj(x1, 0.25, z1), proj(x0, 0.25, z1)];
          draw3DPoly(ctx, cell, bmsStroke, bmsFill, 1);
        }
      }

      // 3. Suspension Wishbones & Steering Tie-Rod
      const steerRad = clamp(sim.steer, -45, 45) * (Math.PI / 180) * 0.72;
      const tieShift = Math.sin(steerRad) * 0.14;
      const axles = [
        { z: 1.32, isFront: true },
        { z: -1.32, isFront: false }
      ];
      axles.forEach(({ z, isFront }) => {
        draw3DLine(ctx, proj(-0.84, 0.35, z), proj(0.84, 0.35, z), 'rgba(148,163,184,0.4)', 1.5);
        for (const s of [-1, 1]) {
          draw3DLine(ctx, proj(s * 0.44, 0.32, z + 0.18), proj(s * 0.84, 0.35, z), 'rgba(56,189,248,0.35)', 1.1);
          draw3DLine(ctx, proj(s * 0.44, 0.32, z - 0.18), proj(s * 0.84, 0.35, z), 'rgba(56,189,248,0.35)', 1.1);
        }
        if (isFront) {
          draw3DLine(ctx, proj(-0.78 + tieShift, 0.33, z - 0.12), proj(0.78 + tieShift, 0.33, z - 0.12), '#38bdf8', 2.2);
        }
      });

      // 4. Internal CAN-2.0 Backbone & ECU Nodes
      const isAtk = sim.threat === 'ATTACK';
      const isFs = sim.threat === 'FAILSAFE';
      const spineCol = isFs ? '#fbbf24' : (isAtk ? '#f87171' : '#38bdf8');
      draw3DLine(ctx, proj(0, 0.42, 1.32), proj(0, 0.42, -1.32), spineCol, 2.2);

      // STM32 Gateway Node Box at Front Tunnel
      const mcu = proj(0, 0.46, 0.75);
      if (mcu) {
        ctx.beginPath();
        ctx.arc(mcu.x, mcu.y, 4.5, 0, Math.PI * 2);
        ctx.fillStyle = spineCol;
        ctx.fill();
      }

      // Animated verified CAN data pulses along the spine
      sim.busPulses.forEach((p) => {
        const pz = 0.75 - p.t * 2.05;
        const pt = proj(0, 0.42, pz);
        if (pt) {
          ctx.beginPath();
          ctx.arc(pt.x, pt.y, 2.6, 0, Math.PI * 2);
          ctx.fillStyle = p.color;
          ctx.fill();
        }
      });

      // 5. Aerodynamic Monocoque Chassis Wireframe
      const lowerLoop = [
        [0, 0.24, 2.08], [0.68, 0.24, 1.88], [0.84, 0.25, 1.32], [0.86, 0.25, -1.32],
        [0.72, 0.26, -1.96], [0, 0.28, -2.06], [-0.72, 0.26, -1.96], [-0.86, 0.25, -1.32],
        [-0.84, 0.25, 1.32], [-0.68, 0.24, 1.88]
      ].map((p) => proj(p[0], p[1], p[2]));

      const beltLoop = [
        [0, 0.50, 2.02], [0.70, 0.54, 1.72], [0.82, 0.64, 0.85], [0.82, 0.68, -0.95],
        [0.74, 0.70, -1.88], [0, 0.72, -1.98], [-0.74, 0.70, -1.88], [-0.82, 0.68, -0.95],
        [-0.82, 0.64, 0.85], [-0.70, 0.54, 1.72]
      ].map((p) => proj(p[0], p[1], p[2]));

      const roofLoop = [
        [0.54, 1.12, 0.26], [0.56, 1.14, -0.68], [-0.56, 1.14, -0.68], [-0.54, 1.12, 0.26]
      ].map((p) => proj(p[0], p[1], p[2]));

      const bodyStroke = isFs ? 'rgba(251, 191, 36, 0.65)' : 'rgba(148, 163, 184, 0.55)';
      const bodyHi = isFs ? 'rgba(251, 191, 36, 0.85)' : 'rgba(56, 189, 248, 0.78)';

      draw3DPoly(ctx, lowerLoop, bodyStroke, 'rgba(10, 20, 38, 0.28)', 1.2);
      draw3DPoly(ctx, beltLoop, bodyHi, 'rgba(15, 29, 52, 0.22)', 1.5);
      draw3DPoly(ctx, roofLoop, bodyHi, 'rgba(56, 189, 248, 0.08)', 1.4);

      // Vertical & A/B/C pillars
      for (let i = 0; i < lowerLoop.length; i++) {
        draw3DLine(ctx, lowerLoop[i], beltLoop[i], 'rgba(148, 163, 184, 0.28)', 1);
      }
      // Windshield A-pillars
      draw3DLine(ctx, beltLoop[2], roofLoop[0], bodyHi, 1.5);
      draw3DLine(ctx, beltLoop[8], roofLoop[3], bodyHi, 1.5);
      // Fastback C-pillars
      draw3DLine(ctx, beltLoop[4], roofLoop[1], bodyStroke, 1.4);
      draw3DLine(ctx, beltLoop[6], roofLoop[2], bodyStroke, 1.4);
      // Hood crease
      draw3DLine(ctx, beltLoop[0], proj(0, 0.68, 0.72), 'rgba(56, 189, 248, 0.35)', 1.1);

      // 6. Powertrain Torque Vectors (Throttle Flux behind rear axle)
      const thrNorm = clamp(sim.thr / 100, 0, 1);
      if (thrNorm > 0.02 && !isFs) {
        const len = 0.45 + thrNorm * 1.9;
        for (const sx of [-0.52, -0.22, 0.22, 0.52]) {
          const zStart = -2.02;
          const phase = (nowSec * (3 + thrNorm * 6) + Math.abs(sx)) % 1;
          const zA = zStart - phase * len * 0.45;
          const zB = zA - len * 0.55;
          draw3DLine(ctx, proj(sx, 0.32, zA), proj(sx, 0.30, zB), `rgba(52, 211, 153, ${0.35 + thrNorm * 0.65})`, 1.8 + thrNorm * 1.4);
        }
      }

      // 7. 4 Articulated 3D Wheels
      const brkNorm = clamp(sim.brk / 100, 0, 1);
      const wheelList = [
        { x: -0.88, z:  1.32, front: true },
        { x:  0.88, z:  1.32, front: true },
        { x: -0.88, z: -1.32, front: false },
        { x:  0.88, z: -1.32, front: false }
      ];
      // Depth sort wheels back-to-front
      wheelList.sort((a, b) => {
        const pa = proj(a.x, 0.35, a.z);
        const pb = proj(b.x, 0.35, b.z);
        return (pb ? pb.z : 0) - (pa ? pa.z : 0);
      });
      wheelList.forEach((w) => {
        drawWheel(ctx, proj, w.x, 0.35, w.z, w.front ? steerRad : 0, sim.wheelSpin, brkNorm, w.front);
      });

      // 8. 3D Geodesic SecOC Cryptographic Shield Dome
      const shieldAlpha = isAtk ? (0.34 + 0.16 * Math.sin(nowSec * 16)) : (isFs ? 0.32 : 0.13);
      const shieldColor = isAtk
        ? `rgba(239, 68, 68, ${shieldAlpha})`
        : (isFs ? `rgba(245, 158, 11, ${shieldAlpha})` : `rgba(56, 189, 248, ${shieldAlpha})`);

      const rxD = 1.48, ryD = 1.05, rzD = 2.62;
      for (const lat of [0.15, 0.55, 0.95]) {
        const ring = [];
        const cL = Math.cos(lat), sL = Math.sin(lat);
        for (let i = 0; i < 20; i++) {
          const a = (i / 20) * Math.PI * 2 + nowSec * (isAtk ? 0.45 : 0.08);
          ring.push(proj(Math.cos(a) * cL * rxD, 0.25 + sL * ryD, Math.sin(a) * cL * rzD));
        }
        draw3DPoly(ctx, ring, shieldColor, null, isAtk ? 1.3 : 0.9);
      }

      // 9. Hostile Intrusion Projectiles & Shield Impact Shockwaves
      for (let i = sim.hostiles.length - 1; i >= 0; i--) {
        const h = sim.hostiles[i];
        h.t += dt * 2.8;
        if (h.t >= 1) {
          sim.shieldHits.push({ x: h.tx, y: h.ty, z: h.tz, age: 0, color: h.color });
          sim.hostiles.splice(i, 1);
          continue;
        }
        const curX = h.sx + (h.tx - h.sx) * h.t;
        const curY = h.sy + (h.ty - h.sy) * h.t;
        const curZ = h.sz + (h.tz - h.sz) * h.t;
        const tailT = Math.max(0, h.t - 0.25);
        const tX = h.sx + (h.tx - h.sx) * tailT;
        const tY = h.sy + (h.ty - h.sy) * tailT;
        const tZ = h.sz + (h.tz - h.sz) * tailT;
        draw3DLine(ctx, proj(tX, tY, tZ), proj(curX, curY, curZ), h.color, 2.6);
      }

      for (let i = sim.shieldHits.length - 1; i >= 0; i--) {
        const hit = sim.shieldHits[i];
        hit.age += dt * 1.9;
        if (hit.age >= 1) {
          sim.shieldHits.splice(i, 1);
          continue;
        }
        const p = proj(hit.x, hit.y, hit.z);
        if (p) {
          const r = (6 + hit.age * 38) * (p.s / 90);
          ctx.beginPath();
          ctx.arc(p.x, p.y, Math.max(4, r), 0, Math.PI * 2);
          ctx.strokeStyle = hit.color;
          ctx.globalAlpha = 1 - hit.age;
          ctx.lineWidth = 2.2;
          ctx.stroke();
          ctx.globalAlpha = 1;
        }
      }

      // 10. Floating 3D CAN Node Labels
      const labels = [
        { p: proj(0, 0.86, 1.55), txt: `0x100 STR ${sim.steer >= 0 ? '+' : ''}${sim.steer.toFixed(1)}°`, col: '#38bdf8' },
        { p: proj(0.95, 0.82, -1.45), txt: `0x101 THR ${sim.thr.toFixed(0)}%`, col: '#34d399' },
        { p: proj(-0.98, 0.72, -1.25), txt: `0x102 BRK ${sim.brk.toFixed(0)}b`, col: '#fbbf24' },
        { p: proj(0, 0.16, 0.0), txt: `0x110 ${sim.volt.toFixed(1)}V · ${sim.temp.toFixed(0)}°C`, col: '#a78bfa' }
      ];
      ctx.font = '700 9.5px JetBrains Mono, Consolas, monospace';
      ctx.textAlign = 'center';
      labels.forEach(({ p, txt, col }) => {
        if (!p) return;
        const tw = ctx.measureText(txt).width + 10;
        ctx.fillStyle = 'rgba(4, 9, 19, 0.78)';
        ctx.strokeStyle = col;
        ctx.lineWidth = 0.8;
        ctx.fillRect(p.x - tw / 2, p.y - 11, tw, 15);
        ctx.strokeRect(p.x - tw / 2, p.y - 11, tw, 15);
        ctx.fillStyle = col;
        ctx.fillText(txt, p.x, p.y);
      });
    }

    function render4DTerrain(ctx, W, H) {
      const cAz = Math.cos(cam.az), sAz = Math.sin(cam.az);
      const cEl = Math.cos(cam.el), sEl = Math.sin(cam.el);
      const fov = Math.min(W, H) * 1.15;
      const cx = W * 0.5, cy = H * 0.56;
      const proj = (x, y, z) => project3D(x, y, z, cAz, sAz, cEl, sEl, fov, cx, cy, cam.dist);

      // Base time-depth platform
      const zMin = -2.4, zMax = 2.4;
      const lanes = [
        { x: -1.5, name: 'THR %',   arr: hist.thr,   scale: 100, col: '#34d399', fill: 'rgba(16,185,129,0.22)' },
        { x: -0.5, name: 'BRK bar', arr: hist.brk,   scale: 100, col: '#fbbf24', fill: 'rgba(245,158,11,0.20)' },
        { x:  0.5, name: 'STR |°|', arr: hist.steer.map((v) => Math.abs(v)), scale: 45, col: '#38bdf8', fill: 'rgba(56,189,248,0.20)' },
        { x:  1.5, name: 'p99 µs',  arr: hist.p99,   scale: 25,  col: '#a78bfa', fill: 'rgba(167,139,250,0.22)' }
      ];

      // Floor grid
      for (let gx = -2.0; gx <= 2.01; gx += 0.5) {
        draw3DLine(ctx, proj(gx, 0, zMin), proj(gx, 0, zMax), 'rgba(148,163,184,0.1)', 1);
      }
      for (let gz = zMin; gz <= zMax + 0.01; gz += 0.6) {
        draw3DLine(ctx, proj(-2.0, 0, gz), proj(2.0, 0, gz), 'rgba(148,163,184,0.1)', 1);
      }

      const n = Math.max(hist.thr.length, 2);
      lanes.forEach((lane) => {
        const topPts = [];
        const botPts = [];
        const len = lane.arr.length;
        for (let i = 0; i < len; i++) {
          const t = len > 1 ? i / (len - 1) : 0;
          const z = zMin + t * (zMax - zMin);
          const h = clamp(num(lane.arr[i], 0) / lane.scale, 0, 1) * 1.45;
          topPts.push(proj(lane.x, h, z));
          botPts.push(proj(lane.x, 0, z));
        }

        if (topPts.length >= 2) {
          // Extruded translucent ribbon wall
          const poly = topPts.concat(botPts.slice().reverse());
          draw3DPoly(ctx, poly, null, lane.fill, 0);
          for (let i = 1; i < topPts.length; i++) {
            draw3DLine(ctx, topPts[i - 1], topPts[i], lane.col, 2.0);
          }
          // Live leading vertical needle
          draw3DLine(ctx, botPts[botPts.length - 1], topPts[topPts.length - 1], '#fff', 1.8);
        }

        // Lane label at front edge
        const lp = proj(lane.x, 0.05, zMax + 0.35);
        if (lp) {
          ctx.font = '700 10px JetBrains Mono, Consolas, monospace';
          ctx.fillStyle = lane.col;
          ctx.textAlign = 'center';
          ctx.fillText(lane.name, lp.x, lp.y);
        }
      });

      // Crimson attack pillars along time axis
      const mLen = hist.marks.length;
      for (let i = 0; i < mLen; i++) {
        const mk = hist.marks[i];
        if (!mk) continue;
        const z = zMin + (mLen > 1 ? i / (mLen - 1) : 1) * (zMax - zMin);
        const col = mk === 'AUTH' ? '#34d399' : (mk === 'FS' ? '#fbbf24' : '#ef4444');
        draw3DLine(ctx, proj(-2.0, 0, z), proj(2.0, 0, z), col, 1.4);
        draw3DLine(ctx, proj(-2.0, 0, z), proj(-2.0, 1.65, z), col, 2.2);
        draw3DLine(ctx, proj(2.0, 0, z), proj(2.0, 1.65, z), col, 2.2);
      }

      if (n < 2) {
        ctx.font = '700 11px JetBrains Mono, Consolas, monospace';
        ctx.fillStyle = '#64748b';
        ctx.textAlign = 'center';
        ctx.fillText('COLLECTING 4D TIME-DEPTH TELEMETRY...', W / 2, H / 2);
      }
    }

    let lastAnimTs = performance.now();
    function animLoop(nowMs) {
      const dt = Math.min(0.05, (nowMs - lastAnimTs) / 1000);
      lastAnimTs = nowMs;
      const nowSec = nowMs / 1000;

      // Smooth interpolation of physical vehicle state
      sim.steer += (sim.targetSteer - sim.steer) * Math.min(1, dt * 12);
      sim.thr   += (sim.targetThr   - sim.thr)   * Math.min(1, dt * 10);
      sim.brk   += (sim.targetBrk   - sim.brk)   * Math.min(1, dt * 12);

      const speedFactor = sim.threat === 'FAILSAFE' ? 0 : Math.max(0, (sim.thr / 100) * 14 - (sim.brk / 100) * 8);
      sim.wheelSpin += speedFactor * dt;
      sim.roadOffset += speedFactor * dt * 0.45;

      // Camera damping & gentle auto-orbit
      if (cam.autoOrbit) cam.targetAz += dt * 0.24;
      cam.az   += (cam.targetAz   - cam.az)   * Math.min(1, dt * 9);
      cam.el   += (cam.targetEl   - cam.el)   * Math.min(1, dt * 9);
      cam.dist += (cam.targetDist - cam.dist) * Math.min(1, dt * 9);

      // Update CAN backbone pulses
      for (let i = sim.busPulses.length - 1; i >= 0; i--) {
        sim.busPulses[i].t += dt * 1.9;
        if (sim.busPulses[i].t > 1) sim.busPulses.splice(i, 1);
      }

      // Render 3D / 4D Canvas
      if (twinW > 0 && twinH > 0) {
        const ctx = el.twinCanvas.getContext('2d');
        ctx.clearRect(0, 0, twinW, twinH);
        if (cam.mode === 'twin') {
          render3DTwin(ctx, twinW, twinH, dt, nowSec);
        } else {
          render4DTerrain(ctx, twinW, twinH);
        }
        const azDeg = Math.round((((cam.az * 180) / Math.PI) % 360 + 360) % 360);
        const elDeg = Math.round((cam.el * 180) / Math.PI);
        el.hudCamInfo.textContent = `${cam.mode.toUpperCase()} · AZ ${azDeg}° · EL ${elDeg}° · ZOOM ${(10 - cam.dist).toFixed(1)}x`;
      }

      requestAnimationFrame(animLoop);
    }

    // =========================================================================
    // TELEMETRY & UI RENDERERS
    // =========================================================================
    function syncToggle(btn, pill, active) {
      btn.classList.toggle('is-active', Boolean(active));
      pill.textContent = active ? 'ACTIVE' : 'STANDBY';
    }

    function setThreatUI(threat) {
      const t = typeof threat === 'string' ? threat.toUpperCase() : 'BOOTING';
      sim.threat = t;
      const map = {
        SECURE:   { cls: 'secure',   txt: 'BUS SECURE // ACTUATOR ARMED',      hud: 'ARMED // VERIFIED' },
        ATTACK:   { cls: 'attack',   txt: 'INTRUSION BLOCKED // SHIELD ACTIVE', hud: 'INTERCEPTING ATTACK' },
        FAILSAFE: { cls: 'failsafe', txt: 'FAIL-SAFE // PWM LOCKED (0%)',       hud: 'LOCKDOWN // 0% PWM' }
      };
      const cfg = map[t] || { cls: '', txt: 'WAITING FOR ROUTERBRIDGE', hud: 'STANDBY' };
      el.threatBadge.className = `threat-state ${cfg.cls}`.trim();
      el.threatText.textContent = cfg.txt;
      el.hudShield.textContent = cfg.hud;

      document.body.classList.toggle('state-attack', t === 'ATTACK');
      document.body.classList.toggle('state-failsafe', t === 'FAILSAFE');

      const isAttack = t === 'ATTACK' || t === 'FAILSAFE';
      el.trace1.classList.toggle('is-attack', isAttack);
      el.trace2.classList.toggle('is-attack', isAttack);
    }

    function setConnectionUI(online, transportLabel) {
      el.connBadge.classList.toggle('online', online);
      el.connBadge.classList.toggle('offline', !online);
      el.connText.textContent = online ? `BRIDGE: ${transportLabel}` : 'BRIDGE: OFFLINE';
      el.hudTransport.textContent = online ? transportLabel : 'OFFLINE';
      if (!online) {
        el.threatBadge.className = 'threat-state';
        el.threatText.textContent = 'LINK LOST // TELEMETRY STALE';
        document.body.classList.remove('state-attack', 'state-failsafe');
      }
    }

    function updateSteeringGauge(deg) {
      const clamped = clamp(deg, -45, 45);
      const pct = (Math.abs(clamped) / 45) * 50;
      if (clamped < 0) {
        el.bSteer.style.left = `${50 - pct}%`;
        el.bSteer.style.width = `${pct}%`;
      } else {
        el.bSteer.style.left = '50%';
        el.bSteer.style.width = `${pct}%`;
      }
    }

    function renderSummary(s, state) {
      const steer = num(s.steer, 0) / 10;
      const thr = num(s.thr, 0) / 10;
      const brk = num(s.brk, 0);
      const bus = num(s.bus_pct, 0);
      const temp = num(s.temp, 31);
      const volt = num(s.v10, 480) / 10;
      const hz = num(state.rx_hz, 0);

      sim.targetSteer = steer;
      sim.targetThr = thr;
      sim.targetBrk = brk;
      sim.volt = volt;
      sim.temp = temp;
      sim.bus = bus;

      el.hudHz.textContent = `${hz.toFixed(1)} Hz`;
      el.vSteer.textContent = `${steer >= 0 ? '+' : ''}${steer.toFixed(1)}°`;
      el.vThr.textContent = `${thr.toFixed(1)}%`;
      el.vBrk.textContent = `${brk.toFixed(1)} bar`;
      el.vBms.textContent = `${volt.toFixed(1)} V`;
      el.vTemp.textContent = `Temp: ${temp.toFixed(0)} °C · Bus Load: ${bus.toFixed(1)}%`;

      updateSteeringGauge(steer);
      el.bThr.style.width = `${clamp(thr, 0, 100)}%`;
      el.bBrk.style.width = `${clamp(brk, 0, 100)}%`;
      el.bBus.style.width = `${clamp(bus * 2, 0, 100)}%`;

      const ok = num(s.ok, 0);
      const rep = num(s.rep, 0);
      const win = num(s.win, 0);
      const mac = num(s.mac, 0);
      const uid = num(s.uid, 0);
      const blk = rep + win + mac + uid;

      // Trigger CAN-2.0 backbone pulse on new verified frame
      if (ok > sim.okCount) {
        sim.busPulses.push({ t: 0, color: '#34d399' });
        if (sim.busPulses.length > 14) sim.busPulses.shift();
      }
      sim.okCount = ok;

      // Trigger 3D shield deflection & audio on new blocked frame or log event
      const logCount = Math.max(0, Math.trunc(num(state.log_count, 0)));
      if (blk > sim.blkCount) {
        spawnShieldImpact('#ef4444');
        triggerAlertFx('ATTACK');
      } else if (logCount > sim.lastLogCount && latestEvents.length) {
        const topType = String(latestEvents[0].type || '').toUpperCase();
        if (topType === 'DROP' || topType === 'IDS_ALERT') {
          spawnShieldImpact('#ef4444');
          triggerAlertFx('ATTACK');
        } else if (topType === 'FAILSAFE') {
          spawnShieldImpact('#f59e0b');
          triggerAlertFx('FAILSAFE');
        } else if (topType === 'REKEY_OK' || topType === 'RESYNC_OK') {
          spawnShieldImpact('#34d399');
          triggerAlertFx('AUTH');
        }
      }
      sim.blkCount = blk;
      sim.lastLogCount = logCount;

      el.mOk.textContent = ok.toLocaleString();
      el.mBlk.textContent = blk.toLocaleString();
      el.intOk.textContent = ok.toLocaleString();
      el.intBlk.textContent = blk.toLocaleString();

      const p50 = num(s.p50_us, 0);
      const p99 = num(s.p99_us, 0);
      const fast = num(s.fast_us, 0);
      sim.p99 = p99;
      el.mLat.textContent = `${p50.toFixed(2)} / ${p99.toFixed(2)} µs`;
      el.mFast.textContent = `${fast.toFixed(2)} µs`;
      el.intP99.textContent = `${p99.toFixed(2)} µs`;

      // Authenticity Ring Gauge
      const total = ok + blk;
      const ratio = total > 0 ? (ok / total) * 100 : 100;
      const circum = 163.36;
      el.ringArc.style.strokeDashoffset = (circum * (1 - ratio / 100)).toFixed(2);
      el.ringArc.style.stroke = ratio >= 98 ? '#10b981' : (ratio >= 85 ? '#f59e0b' : '#ef4444');
      el.ringPct.textContent = `${ratio.toFixed(ratio === 100 ? 0 : 1)}%`;
      el.ringLabel.textContent = blk > 0 ? `${blk} DEFLECTED` : 'ZERO ANOMALIES';

      // WCET budget bar against 50 us deadline
      const budgetUs = 50.0;
      el.barP50.style.width = `${clamp((p50 / budgetUs) * 100, 0, 100)}%`;
      el.barP99.style.width = `${clamp((p99 / budgetUs) * 100, 0, 100)}%`;
      el.wcetPct.textContent = `${Math.round((p99 / budgetUs) * 100)}% OF 50µs`;

      // Intrusion vectors
      el.cRep.textContent = rep;
      el.cMac.textContent = mac;
      el.cWin.textContent = win;
      el.cUid.textContent = uid;
      el.cResync.textContent = num(s.resync_ok, 0);
      el.cRekey.textContent = num(s.rekey, 0);
      el.floodBadge.textContent = `IDS FLOOD: ${num(s.flood, 0)}`;

      el.vecRep.classList.toggle('has-hits', rep > 0);
      el.vecMac.classList.toggle('has-hits', mac > 0);
      el.vecWin.classList.toggle('has-hits', win > 0);
      el.vecUid.classList.toggle('has-hits', uid > 0);

      // Sync live hardware state to buttons & architecture strip
      const isHw = Boolean(s.hw_aes);
      const prof = num(s.p, 1);
      const isAtomic = Boolean(s.atomic);
      const epoch = num(s.ke, 1);

      syncToggle(el.btnH, el.stH, isHw);
      syncToggle(el.btnW, el.stW, !isHw);
      syncToggle(el.btn1, el.st1, prof === 1);
      syncToggle(el.btn3, el.st3, prof === 3);
      syncToggle(el.btnA, el.stA, isAtomic);
      syncToggle(el.btnR, el.stR, !isAtomic);

      el.chipCrypto.textContent = isHw ? 'STM32 HW-AES' : 'PORTABLE SW-AES';
      el.chipEpoch.textContent = `KEY EPOCH #${epoch}`;
      el.chipProfile.textContent = `AUTOSAR P${prof}`;

      el.mMode.textContent = `AUTOSAR P${prof} · ${isHw ? 'STM32U585 HW-AES' : 'SW AES-128'} · ${isAtomic ? 'ATOMIC IRQ-LOCK' : 'PREEMPTIBLE RTOS'} · Epoch #${epoch}`;
      el.mBus.textContent = `Bus Load: ${bus.toFixed(1)}% · Flood IDS: ${num(s.flood, 0)} · Resyncs: ${num(s.resync_ok, 0)}`;

      el.logHdr.textContent = `${logCount.toLocaleString()} event${logCount === 1 ? '' : 's'} persisted to /home/arduino/aegis_forensic_events.jsonl`;
      el.dockLogBadge.textContent = logCount > 99 ? '99+' : String(logCount);
      el.dockLogBadge.classList.toggle('show', logCount > 0);
    }

    // =========================================================================
    // MULTI-TRACE DIGITAL STORAGE OSCILLOSCOPE (MOUSE + TOUCH)
    // =========================================================================
    function resizeCanvases() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2.5);

      const sr = el.waveCanvas.getBoundingClientRect();
      if (sr.width && sr.height) {
        el.waveCanvas.width = Math.round(sr.width * dpr);
        el.waveCanvas.height = Math.round(sr.height * dpr);
        el.waveCanvas.getContext('2d').setTransform(dpr, 0, 0, dpr, 0, 0);
        scopeW = sr.width;
        scopeH = sr.height;
        drawScope();
      }

      const tr = el.twinViewport.getBoundingClientRect();
      if (tr.width && tr.height) {
        el.twinCanvas.width = Math.round(tr.width * dpr);
        el.twinCanvas.height = Math.round(tr.height * dpr);
        el.twinCanvas.getContext('2d').setTransform(dpr, 0, 0, dpr, 0, 0);
        twinW = tr.width;
        twinH = tr.height;
      }
    }

    function drawScope() {
      const ctx = el.waveCanvas.getContext('2d');
      if (!ctx || !scopeW || !scopeH) return;

      const data = scopeHold && frozenHist ? frozenHist : hist;
      const padL = 36, padR = 14, padT = 18, padB = 22;
      const plotW = Math.max(1, scopeW - padL - padR);
      const plotH = Math.max(1, scopeH - padT - padB);

      ctx.clearRect(0, 0, scopeW, scopeH);

      ctx.font = '10px JetBrains Mono, Consolas, monospace';
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';

      [100, 75, 50, 25, 0].forEach((val) => {
        const y = padT + ((100 - val) / 100) * plotH;
        ctx.beginPath();
        ctx.strokeStyle = val === 50 ? 'rgba(56, 189, 248, 0.16)' : 'rgba(148, 163, 184, 0.08)';
        ctx.lineWidth = 1;
        ctx.setLineDash(val === 50 ? [4, 4] : []);
        ctx.moveTo(padL, y);
        ctx.lineTo(scopeW - padR, y);
        ctx.stroke();
        ctx.setLineDash([]);
        if (val % 50 === 0) {
          ctx.fillStyle = '#64748b';
          ctx.fillText(String(val), padL - 8, y);
        }
      });

      for (let i = 1; i < 6; i++) {
        const x = padL + (i / 6) * plotW;
        ctx.beginPath();
        ctx.strokeStyle = 'rgba(148, 163, 184, 0.06)';
        ctx.moveTo(x, padT);
        ctx.lineTo(x, padT + plotH);
        ctx.stroke();
      }

      ctx.textAlign = 'left';
      ctx.textBaseline = 'alphabetic';
      ctx.fillStyle = '#64748b';
      ctx.fillText('0–100% / ±45° / 0–50µs', padL, scopeH - 6);
      ctx.textAlign = 'right';
      ctx.fillText(`${scopeHold ? 'HOLD' : 'LIVE'} · ${data.thr.length}-SAMPLE BUFFER`, scopeW - padR, scopeH - 6);

      const n = data.thr.length;
      if (n < 2) {
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillStyle = '#64748b';
        ctx.fillText('AWAITING VERIFIED CAN-2.0 STREAM...', padL + plotW / 2, padT + plotH / 2);
        return;
      }

      const xAt = (i) => padL + (i / (n - 1)) * plotW;
      const yPct = (v) => padT + ((100 - clamp(v, 0, 100)) / 100) * plotH;

      // Vertical event markers (attacks / failsafe / auth)
      data.marks.forEach((mk, i) => {
        if (!mk) return;
        const x = xAt(i);
        ctx.beginPath();
        ctx.strokeStyle = mk === 'AUTH' ? 'rgba(52,211,153,0.45)' : (mk === 'FS' ? 'rgba(251,191,36,0.55)' : 'rgba(239,68,68,0.55)');
        ctx.lineWidth = 1.4;
        ctx.moveTo(x, padT);
        ctx.lineTo(x, padT + plotH);
        ctx.stroke();
      });

      const plotLine = (arr, mapFn, color, width, dash = [], fillGrad = false) => {
        if (!arr || arr.length < 2) return [];
        const pts = arr.map((v, i) => ({ x: xAt(i), y: yPct(mapFn(num(v, 0))), val: num(v, 0) }));
        if (fillGrad) {
          ctx.beginPath();
          ctx.moveTo(pts[0].x, padT + plotH);
          pts.forEach((p) => ctx.lineTo(p.x, p.y));
          ctx.lineTo(pts[pts.length - 1].x, padT + plotH);
          ctx.closePath();
          const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
          grad.addColorStop(0, 'rgba(16, 185, 129, 0.24)');
          grad.addColorStop(1, 'rgba(16, 185, 129, 0.0)');
          ctx.fillStyle = grad;
          ctx.fill();
        }
        ctx.beginPath();
        pts.forEach((p, i) => (i === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y)));
        ctx.strokeStyle = color;
        ctx.lineWidth = width;
        ctx.lineJoin = 'round';
        ctx.setLineDash(dash);
        ctx.stroke();
        ctx.setLineDash([]);
        return pts;
      };

      const p99Pts   = channels.p99   ? plotLine(data.p99,   (v) => (v / 50) * 100,       'rgba(167,139,250,0.8)', 1.4, [2, 2]) : [];
      const steerPts = channels.steer ? plotLine(data.steer, (v) => 50 + (v / 45) * 50,   'rgba(56,189,248,0.78)', 1.5) : [];
      const brkPts   = channels.brk   ? plotLine(data.brk,   (v) => v,                    'rgba(245,158,11,0.88)', 1.7, [5, 3]) : [];
      const thrPts   = channels.thr   ? plotLine(data.thr,   (v) => v,                    '#34d399',               2.2, [], true) : [];

      if (thrPts.length) {
        const tip = thrPts[thrPts.length - 1];
        ctx.beginPath();
        ctx.arc(tip.x, tip.y, 3.2, 0, Math.PI * 2);
        ctx.fillStyle = '#6ee7b7';
        ctx.fill();
      }

      const idx = hoverIdx >= 0 && hoverIdx < n ? hoverIdx : n - 1;
      if (hoverIdx >= 0 && hoverIdx < n) {
        const hx = xAt(idx);
        ctx.beginPath();
        ctx.strokeStyle = 'rgba(56, 189, 248, 0.65)';
        ctx.lineWidth = 1;
        ctx.moveTo(hx, padT);
        ctx.lineTo(hx, padT + plotH);
        ctx.stroke();
      }

      const tV = num(data.thr[idx], 0).toFixed(1);
      const bV = num(data.brk[idx], 0).toFixed(1);
      const sV = num(data.steer[idx], 0).toFixed(1);
      const lV = num(data.p99[idx], 0).toFixed(2);
      const prefix = hoverIdx >= 0 ? `T-${n - 1 - idx}` : (scopeHold ? 'HOLD' : 'LIVE');
      el.scopeCursor.textContent = `${prefix} · THR ${tV}% · BRK ${bV}b · STR ${sV}° · p99 ${lV}µs`;
    }

    document.querySelectorAll('.ch-toggle').forEach((btn) => {
      btn.addEventListener('click', () => {
        const ch = btn.dataset.ch;
        channels[ch] = !channels[ch];
        btn.classList.toggle('on', channels[ch]);
        drawScope();
      });
    });

    el.holdScopeBtn.addEventListener('click', () => {
      scopeHold = !scopeHold;
      el.holdScopeBtn.classList.toggle('active', scopeHold);
      el.holdScopeBtn.textContent = scopeHold ? 'RESUME' : 'HOLD';
      frozenHist = scopeHold ? JSON.parse(JSON.stringify(hist)) : null;
      drawScope();
    });

    function scrubScope(clientX) {
      const data = scopeHold && frozenHist ? frozenHist : hist;
      if (data.thr.length < 2) return;
      const rect = el.waveCanvas.getBoundingClientRect();
      const relX = clamp((clientX - rect.left - 36) / Math.max(1, rect.width - 50), 0, 1);
      hoverIdx = Math.round(relX * (data.thr.length - 1));
      drawScope();
    }

    el.waveCanvas.addEventListener('pointermove', (e) => scrubScope(e.clientX));
    el.waveCanvas.addEventListener('pointerdown', (e) => scrubScope(e.clientX));
    el.waveCanvas.addEventListener('pointerleave', () => { hoverIdx = -1; drawScope(); });

    // =========================================================================
    // FORENSIC LOG RENDERER + SEARCH + FILTER
    // =========================================================================
    function renderEvents() {
      const q = searchQuery.trim().toLowerCase();
      const filtered = latestEvents.filter((ev) => {
        const type = String(ev.type || '').toUpperCase();
        if (activeFilter === 'AUTH') {
          if (type !== 'RESYNC_OK' && type !== 'REKEY_OK') return false;
        } else if (activeFilter !== 'ALL' && type !== activeFilter) {
          return false;
        }
        if (q) {
          const hay = `${ev.wall} ${type} ${ev.id} ${ev.ch} ${ev.reason}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      const frag = document.createDocumentFragment();
      if (!filtered.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 7;
        td.className = 'empty-cell';
        td.textContent = activeFilter === 'ALL' && !q
          ? 'No forensic security events recorded yet.'
          : 'No events matching active filter/search.';
        tr.appendChild(td);
        frag.appendChild(tr);
        el.evBody.replaceChildren(frag);
        return;
      }

      filtered.forEach((e) => {
        const tr = document.createElement('tr');
        const type = String(e.type || 'UNKNOWN').toUpperCase();

        const addTd = (txt, cls = '') => {
          const td = document.createElement('td');
          if (cls) td.className = cls;
          td.textContent = txt === null || txt === undefined || txt === '' ? '—' : String(txt);
          tr.appendChild(td);
        };

        addTd(e.wall);
        const tdType = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = `ev-badge ev-${type}`;
        badge.textContent = type;
        tdType.appendChild(badge);
        tr.appendChild(tdType);

        addTd(e.id);
        addTd(e.ch);
        addTd(e.reason, 'reason-col');
        addTd(num(e.lat_us, 0).toFixed(2));
        const hexFrag = Math.max(0, Math.trunc(num(e.frag, 0))).toString(16).toUpperCase();
        addTd(`0x${hexFrag} / +${num(e.delta, 0)}`);

        frag.appendChild(tr);
      });

      el.evBody.replaceChildren(frag);
    }

    el.logSearch.addEventListener('input', (e) => {
      searchQuery = e.target.value;
      renderEvents();
    });

    document.querySelectorAll('.filter-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.filter-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        activeFilter = btn.dataset.filter;
        renderEvents();
      });
    });

    // =========================================================================
    // STATE INGESTION: REAL-TIME SSE WITH AUTOMATIC /api/state FALLBACK
    // =========================================================================
    function applyState(st, transportLabel) {
      setConnectionUI(true, transportLabel);
      setThreatUI(st.threat);
      hist = {
        thr: Array.isArray(st.throttle_hist) ? st.throttle_hist : [],
        brk: Array.isArray(st.brake_hist) ? st.brake_hist : [],
        steer: Array.isArray(st.steer_hist) ? st.steer_hist : [],
        p99: Array.isArray(st.p99_hist) ? st.p99_hist : [],
        marks: Array.isArray(st.event_marks) ? st.event_marks : []
      };
      latestEvents = Array.isArray(st.events) ? st.events : [];
      renderSummary(st.summary || {}, st);
      if (!scopeHold) drawScope();
      renderEvents();
      el.lastUpdated.textContent = `LAST TELEMETRY SYNC: ${new Date().toLocaleTimeString()} (${transportLabel})`;
    }

    async function fetchJson(url, timeoutMs, options = {}) {
      const ctrl = new AbortController();
      const tid = setTimeout(() => ctrl.abort(), timeoutMs);
      try {
        const res = await fetch(url, { ...options, cache: 'no-store', signal: ctrl.signal });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return await res.json();
      } finally {
        clearTimeout(tid);
      }
    }

    let sse = null;
    let pollTimer = null;
    let sseActive = false;

    function startPollingFallback() {
      if (pollTimer) return;
      const tick = async () => {
        if (sseActive) { pollTimer = null; return; }
        try {
          const st = await fetchJson('/api/state', STATE_TIMEOUT_MS);
          applyState(st, 'POLL');
        } catch (_) {
          setConnectionUI(false, 'OFFLINE');
        }
        pollTimer = setTimeout(tick, POLL_MS);
      };
      tick();
    }

    function connectStream() {
      if (!('EventSource' in window)) {
        startPollingFallback();
        return;
      }
      try {
        sse = new EventSource('/api/stream');
        sse.onopen = () => {
          sseActive = true;
          if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
        };
        sse.onmessage = (ev) => {
          try {
            const st = JSON.parse(ev.data);
            applyState(st, 'SSE');
          } catch (_) {}
        };
        sse.onerror = () => {
          sseActive = false;
          startPollingFallback();
        };
      } catch (_) {
        startPollingFallback();
      }
    }

    // =========================================================================
    // ROUTERBRIDGE RPC COMMAND DISPATCHER + HOTKEYS
    // =========================================================================
    async function sendCmd(ch, label) {
      if (cmdBusy || !ch) return;
      cmdBusy = true;
      const btns = document.querySelectorAll('[data-command]');
      btns.forEach((b) => { b.disabled = true; });
      el.cmdStatus.className = 'rpc-console';
      el.cmdStatus.textContent = `[TX] Dispatching '${ch}' (${label}) via RouterBridge...`;

      try {
        const res = await fetchJson(`/api/cmd?c=${encodeURIComponent(ch)}`, CMD_TIMEOUT_MS, { method: 'POST' });
        el.cmdStatus.className = res.ok ? 'rpc-console ok' : 'rpc-console err';
        el.cmdStatus.textContent = `[ACK] ${res.msg || 'RPC executed'}`;
        if (res.ok) triggerAlertFx('AUTH');
      } catch (err) {
        el.cmdStatus.className = 'rpc-console err';
        el.cmdStatus.textContent = `[ERR] ${err.name === 'AbortError' ? 'RouterBridge RPC timeout' : err.message}`;
      } finally {
        cmdBusy = false;
        btns.forEach((b) => { b.disabled = false; });
      }
    }

    document.querySelectorAll('[data-command]').forEach((btn) => {
      btn.addEventListener('click', () => sendCmd(btn.dataset.command, btn.dataset.label));
    });

    window.addEventListener('keydown', (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const tag = (e.target && e.target.tagName) ? e.target.tagName.toUpperCase() : '';
      if (tag === 'INPUT' || tag === 'TEXTAREA') return;
      const key = e.key.toUpperCase();
      const map = { H: 'H', W: 'W', K: 'K', '1': '1', '3': '3', A: 'A', R: 'R', Z: 'z' };
      if (map[key]) {
        const btn = document.querySelector(`[data-command="${map[key]}"]`);
        if (btn) sendCmd(map[key], btn.dataset.label);
      }
    });

    // Mobile dock active state highlight
    document.querySelectorAll('.dock-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.dock-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
      });
    });

    if ('ResizeObserver' in window) {
      const ro = new ResizeObserver(resizeCanvases);
      ro.observe(el.waveCanvas);
      ro.observe(el.twinViewport);
    } else {
      window.addEventListener('resize', resizeCanvases, { passive: true });
    }

    resizeCanvases();
    connectStream();
    requestAnimationFrame(animLoop);
  </script>
</body>
</html>
"""


class ReuseThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        return

    def _is_authorized(self):
        if not DASHBOARD_USER and not DASHBOARD_PASSWORD:
            return HTTP_HOST in ("127.0.0.1", "::1", "localhost")
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            return False
        try:
            supplied = base64.b64decode(header[6:], validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return False
        expected = f"{DASHBOARD_USER}:{DASHBOARD_PASSWORD}"
        return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))

    def _require_authorized(self):
        if self._is_authorized():
            return True
        body = b"Authentication required\\n"
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="AegisBus dashboard", charset="UTF-8"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
        return False

    def send_json(self, obj, status=200):
        b = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if not self._require_authorized():
            return
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            b = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        elif path == "/api/state":
            b = snapshot_state_json().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        elif path == "/api/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            q = queue.Queue(maxsize=16)
            with sse_lock:
                sse_clients.add(q)
            try:
                initial = snapshot_state_json()
                self.wfile.write(f"data: {initial}\\n\\n".encode("utf-8"))
                self.wfile.flush()
                while True:
                    try:
                        payload = q.get(timeout=1.5)
                        self.wfile.write(f"data: {payload}\\n\\n".encode("utf-8"))
                    except queue.Empty:
                        sync_payload = snapshot_state_json()
                        self.wfile.write(f"data: {sync_payload}\\n\\n".encode("utf-8"))
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                with sse_lock:
                    sse_clients.discard(q)

        elif path == "/api/download_log":
            try:
                with log_lock, open(LOG_FILE, "rb") as f:
                    b = f.read()
            except FileNotFoundError:
                b = b""
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Content-Disposition", "attachment; filename=aegis_forensic_events.jsonl")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if not self._require_authorized():
            return
        parsed = urlparse(self.path)
        if parsed.path != "/api/cmd":
            self.send_response(404)
            self.end_headers()
            return
        qs = parse_qs(parsed.query)
        ch = qs.get("c", [""])[0]
        if ch not in ALLOWED_CMDS:
            self.send_json({"ok": False, "msg": f"Rejected invalid command: {ch!r}"}, status=400)
            return
        try:
            Bridge.call("aegis_cmd", ch)
            self.send_json({"ok": True, "msg": f"Command '{ch}' forwarded to STM32U585"})
        except Exception as e:
            self.send_json({"ok": False, "msg": f"Bridge error: {e}"}, status=502)


Bridge.provide("soc_msg", on_soc_msg)
threading.Thread(
    target=lambda: ReuseThreadingHTTPServer((HTTP_HOST, HTTP_PORT), Handler).serve_forever(),
    daemon=True
).start()

ip = get_local_ip()
print("\n======================================================================")
print("  AEGISBUS-SECOC STANDALONE UNO Q APPLIANCE RUNNING (SSE + 3D/4D HIL)")
print(f"  Open locally:  http://127.0.0.1:{HTTP_PORT}" if HTTP_HOST in ("127.0.0.1", "::1", "localhost") else f"  Open on LAN: http://{ip}:{HTTP_PORT} (HTTP Basic Auth)")
print("======================================================================\n")
App.run()