#!/usr/bin/env python3
"""
Network Diagnostics Web Server
Cross-platform backend: traceroute, TCP ping, WARP detection.
"""

import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify, render_template, request

app = Flask(__name__, template_folder=str(Path(__file__).parent / "templates"))

# ─── Cloudflare IP ranges (for PoP identification) ─────────────────────────
CF_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
CF_NETWORKS = [ipaddress.ip_network(r) for r in CF_RANGES]


def is_cloudflare_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in CF_NETWORKS)
    except ValueError:
        return False


# ─── WARP Detection ─────────────────────────────────────────────────────────
def detect_warp() -> dict:
    """Check Cloudflare WARP status via 1.1.1.1/cdn-cgi/trace."""
    result = {
        "active": False,
        "colo": None,
        "ip": None,
        "warp_mode": "off",
        "gateway": "off",
    }
    try:
        import requests
        resp = requests.get("https://1.1.1.1/cdn-cgi/trace", timeout=5)
        if resp.status_code == 200:
            data = {}
            for line in resp.text.strip().splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    data[k.strip()] = v.strip()
            result["colo"] = data.get("colo")
            result["ip"] = data.get("ip")
            result["warp_mode"] = data.get("warp", "off")
            result["gateway"] = data.get("gateway", "off")
            result["active"] = data.get("warp", "off") in ("on", "plus")
    except Exception:
        pass
    return result


# ─── TCP Ping (pure Python, cross-platform, no root needed) ────────────────
def tcp_ping(host: str, port: int, timeout: float = 3.0) -> dict:
    """TCP connect probe — returns rtt_ms or None."""
    try:
        addr_info = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        if not addr_info:
            return {"alive": False, "rtt_ms": None, "error": "DNS resolution failed"}
        af, socktype, proto, canonname, sa = addr_info[0]
        s = socket.socket(af, socktype, proto)
        s.settimeout(timeout)
        start = time.monotonic()
        s.connect(sa)
        rtt = (time.monotonic() - start) * 1000
        s.close()
        return {"alive": True, "rtt_ms": round(rtt, 2)}
    except socket.timeout:
        return {"alive": False, "rtt_ms": None, "error": "timeout"}
    except OSError as e:
        return {"alive": False, "rtt_ms": None, "error": str(e)}


# ─── Traceroute (cross-platform) ───────────────────────────────────────────
def run_traceroute(host: str, max_hops: int = 15) -> list[dict]:
    """Run traceroute/tracert and return parsed hops."""
    system = platform.system()
    try:
        if system == "Windows":
            cmd = ["tracert", "-d", "-w", "1000", "-h", str(max_hops), host]
        else:
            cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", "-q", "1", host]

        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=45,
        )
        output = proc.stdout
        if system == "Windows":
            hops = _parse_tracert_windows(output)
        else:
            hops = _parse_traceroute_unix(output)

        # Trim trailing consecutive timeouts (e.g. CF tunnel after PoP)
        while len(hops) > 1 and hops[-1].get("loss"):
            hops.pop()

        return hops
    except FileNotFoundError:
        return [{"hop": 0, "ip": None, "rtts": [], "avg_ms": None,
                 "error": "traceroute not found — install it or run with sudo"}]
    except subprocess.TimeoutExpired:
        return [{"hop": 0, "ip": None, "rtts": [], "avg_ms": None,
                 "error": "traceroute timed out"}]


def _parse_traceroute_unix(output: str) -> list[dict]:
    """Parse Unix/macOS traceroute output."""
    hops = []
    for line in output.splitlines():
        # Match lines like: " 1  192.168.1.1 (192.168.1.1)  0.508 ms  0.463 ms  0.433 ms"
        line = line.strip()
        hop_match = re.match(r"^\s*(\d+)\s+(.+)$", line)
        if not hop_match:
            continue

        hop_num = int(hop_match.group(1))
        rest = hop_match.group(2)

        # Check for all timeouts
        if rest.strip() in ("* * *", "* *", "*"):
            hops.append({
                "hop": hop_num, "ip": None, "hostname": None,
                "rtts": [], "avg_ms": None, "loss": True,
            })
            continue

        # Extract IP: "hostname (ip)" or just "ip"
        ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", rest)
        hostname_match = re.match(r"^(\S+)\s+\(", rest)

        ip = ip_match.group(1) if ip_match else None
        hostname = hostname_match.group(1) if hostname_match else ip

        # Extract RTTs
        rtts = [float(m) for m in re.findall(r"([\d.]+)\s*ms", rest)]

        avg_ms = round(sum(rtts) / len(rtts), 2) if rtts else None
        hops.append({
            "hop": hop_num, "ip": ip, "hostname": hostname,
            "rtts": rtts, "avg_ms": avg_ms, "loss": False,
        })

    return hops


def _parse_tracert_windows(output: str) -> list[dict]:
    """Parse Windows tracert output."""
    hops = []
    for line in output.splitlines():
        line = line.strip()
        # Match: "  1    <1 ms    <1 ms    <1 ms  192.168.1.1"
        hop_match = re.match(r"^\s*(\d+)", line)
        if not hop_match:
            continue

        hop_num = int(hop_match.group(1))

        # All timeouts
        if "Request timed out" in line or line.count("*") >= 3:
            hops.append({
                "hop": hop_num, "ip": None, "hostname": None,
                "rtts": [], "avg_ms": None, "loss": True,
            })
            continue

        # Extract IP (last token or in brackets)
        ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
        bracket_match = re.search(r"\[(\d+\.\d+\.\d+\.\d+)\]", line)
        ip = (bracket_match or ip_match)
        ip = ip.group(1) if ip else None

        # Extract RTTs — handle "<1 ms" as 0.5
        rtts = []
        for m in re.finditer(r"(<?\d+)\s*ms", line):
            val = m.group(1)
            if val.startswith("<"):
                rtts.append(0.5)
            else:
                rtts.append(float(val))

        avg_ms = round(sum(rtts) / len(rtts), 2) if rtts else None
        hops.append({
            "hop": hop_num, "ip": ip, "hostname": ip,
            "rtts": rtts, "avg_ms": avg_ms, "loss": False,
        })

    return hops


# ─── Reverse DNS (best effort) ─────────────────────────────────────────────
def reverse_dns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


# ─── Scan Manager ───────────────────────────────────────────────────────────
class ScanManager:
    def __init__(self):
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.state = self._empty_state()

    def _empty_state(self):
        return {
            "running": False,
            "host": None,
            "port": None,
            "phase": "idle",
            "warp": None,
            "hops": [],
            "tcp_pings": [],
            "summary": None,
            "segments": None,
            "started_at": None,
        }

    def start(self, host: str, port: int):
        self.stop()
        self._stop.clear()
        with self._lock:
            self.state = self._empty_state()
            self.state["running"] = True
            self.state["host"] = host
            self.state["port"] = port
            self.state["started_at"] = datetime.now().isoformat()
        self._thread = threading.Thread(target=self._run, args=(host, port), daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        with self._lock:
            self.state["running"] = False
            self.state["phase"] = "stopped"

    def get_state(self):
        with self._lock:
            return json.loads(json.dumps(self.state))

    def _update(self, **kw):
        with self._lock:
            self.state.update(kw)

    def _run(self, host: str, port: int):
        try:
            # Phase 1: WARP detection
            self._update(phase="Detecting Cloudflare WARP...")
            warp = detect_warp()
            self._update(warp=warp)

            if self._stop.is_set():
                return

            # Phase 2: DNS resolution
            self._update(phase="Resolving target...")
            try:
                dest_ip = socket.gethostbyname(host)
            except socket.gaierror:
                dest_ip = host
            self._update(dest_ip=dest_ip)

            if self._stop.is_set():
                return

            # Phase 3: Traceroute
            self._update(phase="Running traceroute...")
            hops = run_traceroute(host)

            # Enrich hops with CF detection and reverse DNS
            for h in hops:
                if h.get("ip"):
                    h["is_cloudflare"] = is_cloudflare_ip(h["ip"])
                    rdns = reverse_dns(h["ip"])
                    if rdns and rdns != h["ip"]:
                        h["hostname"] = rdns
                else:
                    h["is_cloudflare"] = False

            self._update(hops=hops)

            if self._stop.is_set():
                return

            # Phase 4: Compute segments
            segments = self._compute_segments(hops, warp, dest_ip)
            self._update(segments=segments)

            # Find CF PoP IP for segment-level monitoring
            cf_pop_ip = None
            for h in hops:
                if h.get("is_cloudflare") and h.get("ip"):
                    cf_pop_ip = h["ip"]
                    break

            # Phase 5: Continuous TCP ping
            self._update(phase="Monitoring connection...")
            prev_rtt = None
            prev_cf_rtt = None
            ewma_jitter = 0.0
            ewma_cf_jitter = 0.0
            ping_results = []
            seq = 0

            while not self._stop.is_set():
                seq += 1
                result = tcp_ping(host, port)
                rtt = result["rtt_ms"]
                jitter = None
                if rtt is not None and prev_rtt is not None:
                    delta = abs(rtt - prev_rtt)
                    ewma_jitter = ewma_jitter + (delta - ewma_jitter) / 16.0
                    jitter = round(ewma_jitter, 2)
                prev_rtt = rtt

                # Ping CF edge (1.1.1.1:443) for CF PoP latency
                cf_rtt = None
                cf_jitter = None
                if cf_pop_ip:
                    cf_result = tcp_ping("1.1.1.1", 443, timeout=2.0)
                    cf_rtt = cf_result["rtt_ms"]
                    if cf_rtt is not None and prev_cf_rtt is not None:
                        cf_delta = abs(cf_rtt - prev_cf_rtt)
                        ewma_cf_jitter = ewma_cf_jitter + (cf_delta - ewma_cf_jitter) / 16.0
                        cf_jitter = round(ewma_cf_jitter, 2)
                    prev_cf_rtt = cf_rtt

                ping_entry = {
                    "seq": seq,
                    "timestamp": datetime.now().isoformat(),
                    "alive": result["alive"],
                    "rtt_ms": rtt,
                    "jitter_ms": jitter,
                    "cf_rtt_ms": cf_rtt,
                    "cf_jitter_ms": cf_jitter,
                    "error": result.get("error"),
                }
                ping_results.append(ping_entry)

                # Keep last 300 pings in memory
                if len(ping_results) > 300:
                    ping_results = ping_results[-300:]

                # Compute running summary
                recent = ping_results[-60:]  # last 60 probes
                rtts = [p["rtt_ms"] for p in recent if p["rtt_ms"] is not None]
                jitters = [p["jitter_ms"] for p in recent if p["jitter_ms"] is not None]
                alive_count = sum(1 for p in recent if p["alive"])

                summary = {
                    "total_probes": seq,
                    "recent_window": len(recent),
                    "availability": round(alive_count / len(recent) * 100, 1) if recent else 0,
                    "loss_pct": round((1 - alive_count / len(recent)) * 100, 1) if recent else 100,
                    "rtt_min": round(min(rtts), 1) if rtts else None,
                    "rtt_avg": round(sum(rtts) / len(rtts), 1) if rtts else None,
                    "rtt_max": round(max(rtts), 1) if rtts else None,
                    "rtt_last": rtts[-1] if rtts else None,
                    "jitter_avg": round(sum(jitters) / len(jitters), 1) if jitters else None,
                    "jitter_max": round(max(jitters), 1) if jitters else None,
                }

                # p95 / p99
                if len(rtts) >= 5:
                    sorted_rtts = sorted(rtts)
                    summary["rtt_p95"] = round(sorted_rtts[int(len(sorted_rtts) * 0.95)], 1)
                    summary["rtt_p99"] = round(sorted_rtts[int(len(sorted_rtts) * 0.99)], 1)

                # CF PoP stats
                cf_rtts = [p["cf_rtt_ms"] for p in recent if p.get("cf_rtt_ms") is not None]
                if cf_rtts:
                    summary["cf_rtt_avg"] = round(sum(cf_rtts) / len(cf_rtts), 1)
                    summary["cf_rtt_last"] = cf_rtts[-1]
                    cf_jitters = [p["cf_jitter_ms"] for p in recent if p.get("cf_jitter_ms") is not None]
                    if cf_jitters:
                        summary["cf_jitter_avg"] = round(sum(cf_jitters) / len(cf_jitters), 1)
                        summary["cf_jitter_max"] = round(max(cf_jitters), 1)
                        summary["cf_jitter_last"] = cf_jitters[-1]
                    else:
                        summary["cf_jitter_avg"] = None
                        summary["cf_jitter_max"] = None
                        summary["cf_jitter_last"] = None

                # Update segments dynamically with live ping data
                live_segments = self._compute_segments(
                    hops, warp, dest_ip,
                    dest_rtt=summary.get("rtt_avg"),
                    cf_rtt=summary.get("cf_rtt_avg"),
                    dest_jitter=summary.get("jitter_avg"),
                    cf_jitter=summary.get("cf_jitter_avg"),
                )

                with self._lock:
                    self.state["tcp_pings"] = ping_results[-60:]
                    self.state["summary"] = summary
                    self.state["segments"] = live_segments

                self._stop.wait(2)  # probe every 2 seconds

        except Exception as e:
            self._update(phase=f"Error: {e}")
        finally:
            self._update(running=False, phase="stopped")

    def _compute_segments(self, hops, warp, dest_ip, dest_rtt=None, cf_rtt=None,
                          dest_jitter=None, cf_jitter=None):
        """Break path into meaningful segments for display.
        dest_rtt/cf_rtt: live TCP ping averages (override traceroute data).
        dest_jitter/cf_jitter: live EWMA jitter averages.
        """
        segments = []
        cf_hop_idx = None

        # Find the first CF hop
        for i, h in enumerate(hops):
            if h.get("is_cloudflare"):
                cf_hop_idx = i
                break

        # Find last responding hop before destination
        dying_at = None
        for i, h in enumerate(hops):
            if h.get("loss"):
                dying_at = dying_at or i

        # Use live CF RTT if available, else traceroute
        cf_ms = cf_rtt
        if cf_ms is None and cf_hop_idx is not None:
            cf_ms = hops[cf_hop_idx].get("avg_ms")

        # Use live dest RTT if available
        dest_ms = dest_rtt

        # Segment: PC to CF PoP
        if cf_hop_idx is not None:
            cf_hop = hops[cf_hop_idx]
            colo = warp.get("colo", "?") if warp else "?"
            segments.append({
                "label": f"PC → CF PoP ({colo})",
                "from": "Your PC",
                "to": f"CF {colo} ({cf_hop.get('ip', '?')})",
                "latency_ms": round(cf_ms, 1) if cf_ms else cf_hop.get("avg_ms"),
                "jitter_ms": round(cf_jitter, 1) if cf_jitter is not None else None,
                "status": _latency_status(cf_ms),
                "is_cf": True,
            })

            # Segment: CF PoP to Destination (estimated: dest - PoP)
            if dest_ms is not None and cf_ms is not None:
                delta = round(max(0, dest_ms - cf_ms), 1)
                segments.append({
                    "label": f"CF PoP ({colo}) → Destination (est.)",
                    "from": f"CF {colo}",
                    "to": dest_ip,
                    "latency_ms": delta,
                    "jitter_ms": None,
                    "status": _latency_status(delta),
                    "estimated": True,
                })
        elif hops and hops[0].get("avg_ms") is not None:
            # No CF hop found — show gateway segment
            segments.append({
                "label": "PC → Gateway",
                "from": "Your PC",
                "to": hops[0].get("ip", "Gateway"),
                "latency_ms": hops[0]["avg_ms"],
                "jitter_ms": None,
                "status": _latency_status(hops[0]["avg_ms"]),
            })

        # Segment: PC to Destination
        if dest_ms is not None:
            segments.append({
                "label": "PC → Destination",
                "from": "Your PC",
                "to": dest_ip,
                "latency_ms": round(dest_ms, 1),
                "jitter_ms": round(dest_jitter, 1) if dest_jitter is not None else None,
                "status": _latency_status(dest_ms),
            })

        # Mark if path is dying somewhere
        if dying_at is not None and dest_ms is None:
            prev_hop = hops[dying_at - 1] if dying_at > 0 else None
            segments.append({
                "label": "Connection Issue",
                "from": prev_hop.get("ip", "?") if prev_hop else "?",
                "to": f"Hop {hops[dying_at]['hop']} (timeout)",
                "latency_ms": None,
                "jitter_ms": None,
                "status": "dead",
                "dying_hop": dying_at,
            })

        return segments


def _latency_status(ms):
    if ms is None:
        return "unknown"
    if ms < 50:
        return "good"
    if ms < 150:
        return "ok"
    if ms < 300:
        return "warn"
    return "bad"


# ─── Global scan manager ───────────────────────────────────────────────────
scan_mgr = ScanManager()


# ─── Routes ─────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def start_scan():
    data = request.get_json(force=True)
    host = data.get("host", "").strip()
    port = data.get("port")

    if not host:
        return jsonify({"error": "host is required"}), 400
    try:
        port = int(port)
    except (TypeError, ValueError):
        return jsonify({"error": "valid port is required"}), 400

    scan_mgr.start(host, port)
    return jsonify({"status": "started", "host": host, "port": port})


@app.route("/api/scan/stop", methods=["POST"])
def stop_scan():
    scan_mgr.stop()
    return jsonify({"status": "stopped"})


@app.route("/api/scan/status")
def scan_status():
    return jsonify(scan_mgr.get_state())


@app.route("/api/warp")
def warp_check():
    return jsonify(detect_warp())


@app.route("/api/scan/export")
def export_csv():
    """Export TCP ping data as CSV download."""
    import csv
    import io

    state = scan_mgr.get_state()
    pings = state.get("tcp_pings", [])
    if not pings:
        return jsonify({"error": "No scan data to export."}), 400

    output = io.StringIO()
    fields = ["seq", "timestamp", "alive", "rtt_ms", "jitter_ms", "cf_rtt_ms", "cf_jitter_ms", "error"]
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for p in pings:
        writer.writerow(p)

    host = state.get("host", "unknown")
    port = state.get("port", "0")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"netdiag_{host}_{port}_{ts}.csv"

    from flask import Response
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/api/scan/report")
def export_report():
    """Generate and download a PPTX report from current scan data."""
    state = scan_mgr.get_state()
    if not state.get("summary"):
        return jsonify({"error": "No scan data to export."}), 400

    from generate_report import generate_report
    import tempfile

    host = state.get("host", "unknown")
    port = state.get("port", "0")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"netdiag_{host}_{port}_{ts}.pptx"

    tmp = tempfile.NamedTemporaryFile(suffix=".pptx", delete=False)
    tmp.close()
    generate_report(state, tmp.name)

    from flask import send_file
    return send_file(tmp.name, as_attachment=True, download_name=filename,
                     mimetype="application/vnd.openxmlformats-officedocument.presentationml.presentation")


@app.route("/api/interpret", methods=["POST"])
def interpret():
    """Send scan results to Claude for interpretation."""
    data = request.get_json(force=True)
    api_key = data.get("api_key", "").strip() or os.environ.get("ANTHROPIC_API_KEY", "")

    if not api_key:
        return jsonify({"error": "No API key provided. Set ANTHROPIC_API_KEY or enter it in the UI."}), 400

    state = scan_mgr.get_state()
    if not state.get("summary") and not state.get("hops"):
        return jsonify({"error": "No scan data available. Run a scan first."}), 400

    # Build context for Claude
    context = {
        "target": f"{state.get('host')}:{state.get('port')}",
        "warp": state.get("warp"),
        "hops": state.get("hops"),
        "segments": state.get("segments"),
        "summary": state.get("summary"),
    }

    prompt = f"""You are a network engineer analyzing diagnostic results for a connection from a user's PC to a destination.

The user is in Cape Town, South Africa, connecting through a Johannesburg Cloudflare Tunnel connector.

Here are the scan results (JSON):
{json.dumps(context, indent=2)}

Provide a clear, actionable interpretation:
1. Overall connection health assessment (1 sentence)
2. Where latency is being added (which segment: PC→CF PoP, CF PoP→Destination via tunnel, etc.)
3. Any issues detected (packet loss, high jitter, timeouts, dying hops)
4. Specific recommendations to improve the connection

Keep it concise and practical. Use bullet points. Focus on what the user can act on."""

    try:
        import requests as req_lib
        resp = req_lib.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 1024,
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout=30,
        )
        if resp.status_code != 200:
            error_detail = resp.json().get("error", {}).get("message", resp.text[:200])
            return jsonify({"error": f"Claude API error: {error_detail}"}), 502

        result = resp.json()
        text = result["content"][0]["text"]
        return jsonify({"interpretation": text})

    except Exception as e:
        return jsonify({"error": f"Failed to call Claude API: {e}"}), 500


if __name__ == "__main__":
    print("\n  Network Diagnostics Tool")
    print(f"  Open http://localhost:9999 in your browser\n")
    app.run(host="0.0.0.0", port=9999, debug=False)
