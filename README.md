# Network Diagnostics Tool

A real-time network connectivity diagnostic tool with a web dashboard. Measures latency, jitter, packet loss, and path quality with Cloudflare WARP/Tunnel awareness.

## Features

- **WARP Detection** — automatically detects Cloudflare WARP status, mode, and nearest PoP
- **Traceroute with CF awareness** — maps network hops and identifies Cloudflare PoP entry points
- **Continuous TCP Ping** — measures RTT, jitter (RFC 3550 EWMA), and availability via TCP handshake timing
- **Dual-path monitoring** — simultaneously monitors PC → Destination and PC → CF PoP latency
- **Live dashboard** — real-time KPI tiles, topology diagram, RTT/jitter charts, and path segment breakdown
- **AI interpretation** — optional AI-powered analysis of connectivity results
- **CSV export** — download raw probe data for offline analysis
- **CLI monitor** (`netmon.py`) — standalone script using mtr, hping3, and tcping for deeper analysis

## Prerequisites

### Web Dashboard (app.py)

- **Python 3.8+** with pip
- A modern web browser
- **traceroute** (macOS/Linux) or **tracert** (Windows) — pre-installed on most systems

RTT and jitter in the web dashboard use Python's built-in `socket` module — no extra tools needed.

### CLI Monitor (netmon.py)

The standalone CLI script provides deeper analysis using external tools:

- **mtr** — TCP traceroute + ping (path quality over time)
- **hping3** — TCP SYN probes for precise RTT
- **tcping** — lightweight TCP ping (optional, falls back to Python socket)

```bash
# macOS
brew install mtr hping tcping

# Ubuntu/Debian
sudo apt install mtr hping3 tcping
```

> **Note:** `netmon.py` requires `sudo` for hping3 and mtr TCP mode.

## Quick Start

```bash
cd network-troubleshooting
python3 run.py
```

The launcher will:
1. Create a Python virtual environment (`venv/`) if needed
2. Install dependencies (`flask`, `requests`)
3. Start the web server on **http://localhost:9999**
4. Open your browser to the dashboard

Press **Ctrl+C** to stop the server.

> On Windows, use `python run.py` or `py run.py`.

## Usage

### Web Dashboard

1. Enter a **hostname** (e.g. `ai.rain.network`) and **port** (default 443)
2. Click **Start Scan** to begin diagnostics
3. Watch real-time metrics update: latency, jitter, availability, path segments
4. Click **Interpret with AI** for an AI-generated analysis
5. Click **Download CSV** to export probe data
6. Click **Stop** to end the scan

### CLI Monitor

```bash
sudo python3 netmon.py host1:443 host2:80 --interval 2 --mtr-cycle 60
```

Options:
- `--interval` — seconds between tcping/hping3 probes (default: 1)
- `--mtr-cycle` — seconds between mtr reports (default: 30)
- `--no-hping` / `--no-mtr` / `--no-tcping` — disable individual probes
- `--log-dir` — directory for CSV logs (default: `logs/`)

## Project Structure

```
network-troubleshooting/
├── app.py              # Flask web server (dashboard backend)
├── netmon.py           # Standalone CLI network monitor
├── generate_report.py  # PPTX report generator
├── run.py              # Cross-platform launcher
├── requirements.txt    # Python dependencies
└── templates/
    └── index.html      # Dashboard frontend (single-page app)
```

## Methodology

| Phase | What it does |
|-------|-------------|
| WARP Detection | Queries `1.1.1.1/cdn-cgi/trace` for WARP status, colo, gateway |
| DNS Resolution | Resolves target hostname via system DNS |
| Traceroute | UDP probes to map hops; checks each against CF IP ranges |
| TCP Ping (Dest) | TCP SYN→SYN-ACK timing to target host:port every 2s |
| TCP Ping (CF) | Same method to `1.1.1.1:443` for PC→PoP baseline |

**Jitter** is computed using RFC 3550 EWMA: `J = J + (|D| - J) / 16`

**Latency thresholds:** Good (<50ms) · OK (50-150ms) · Elevated (150-300ms) · High (>300ms)

## Troubleshooting

- **Port 9999 in use** — stop the other instance or change `PORT` in `run.py`
- **Traceroute all timeouts** — firewalls may block UDP probes; try `sudo python3 run.py` for ICMP mode
- **Permission denied** — ensure write access to the project folder (needed for `venv/` and `logs/`)
- **Dependencies fail** — check internet and run `python3 -m pip install --upgrade pip`
