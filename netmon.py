#!/usr/bin/env python3
"""
Network Monitoring Script
Runs continuous latency, jitter, and connection quality checks
using mtr (TCP mode), hping3, and tcping against a target host:port.

Usage:
    python netmon.py <host:port> [host:port ...] [--interval SECONDS] [--log-dir DIR]

Requires: mtr, hping3, tcping (installed on the system)
Must run with sudo for hping3 and mtr TCP mode.
"""

import argparse
import csv
import datetime
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path


# ── ANSI colors ──────────────────────────────────────────────────────────────
class C:
    HEADER = "\033[95m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


# ── Globals ──────────────────────────────────────────────────────────────────
stop_event = threading.Event()


def ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ensure_tool(name: str, required: bool = True) -> bool:
    """Check that a CLI tool is available on PATH using shutil.which()."""
    if shutil.which(name):
        return True
    if required:
        print(f"{C.RED}[!] '{name}' not found on PATH. Please install it.{C.RESET}")
        sys.exit(1)
    else:
        print(f"{C.YELLOW}[!] '{name}' not found — will use Python socket fallback.{C.RESET}")
        return False


# ── CSV logger ───────────────────────────────────────────────────────────────
class CSVLogger:
    def __init__(self, path: Path, fieldnames: list[str]):
        self.path = path
        self.fieldnames = ["timestamp"] + fieldnames
        self._file = open(path, "w", newline="")
        self._writer = csv.DictWriter(self._file, fieldnames=self.fieldnames)
        self._writer.writeheader()
        self._lock = threading.Lock()

    def write(self, row: dict):
        row["timestamp"] = ts()
        with self._lock:
            self._writer.writerow(row)
            self._file.flush()

    def close(self):
        self._file.close()


# ── TCP socket RTT helper ────────────────────────────────────────────────────
def _tcp_socket_rtt(host: str, port: int, timeout: float = 5.0):
    """Measure TCP handshake RTT using a raw socket connect (SYN→SYN-ACK).
    Returns (rtt_ms, True) on success, (None, False) on failure."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        start = time.monotonic()
        s.connect((host, port))
        rtt = (time.monotonic() - start) * 1000
        s.close()
        return round(rtt, 2), True
    except (socket.timeout, OSError):
        return None, False


# ── tcping probe ─────────────────────────────────────────────────────────────
def run_tcping(host: str, port: int, interval: float, logger: CSVLogger):
    """
    Sends TCP pings via tcping CLI when available, falling back to a pure
    Python TCP socket connect for accurate RTT measurement.
    """
    print(f"\n{C.BOLD}{C.CYAN}[tcping]{C.RESET} Starting TCP ping → {host}:{port} "
          f"(interval {interval}s)")

    has_tcping = shutil.which("tcping") is not None
    prev_rtt = None
    ewma_jitter = 0.0
    count = 0
    rtts = []

    while not stop_event.is_set():
        rtt = None
        alive = False

        if has_tcping:
            try:
                proc = subprocess.run(
                    ["tcping", "-t", str(max(1, int(interval))), host, str(port)],
                    capture_output=True, text=True, timeout=interval + 5,
                )
                output = proc.stdout + proc.stderr
                # Try to extract ms from tcping output (Linux versions report it)
                ms_match = re.search(r"([\d.]+)\s*ms", output)
                if ms_match:
                    rtt = float(ms_match.group(1))
                    alive = True
                elif "open" in output.lower():
                    # macOS tcping reports "open" but no RTT — use socket fallback
                    rtt, alive = _tcp_socket_rtt(host, port, timeout=interval + 2)
                # Check for closed/refused
                if not alive and ("closed" in output.lower() or "refused" in output.lower()):
                    alive = False
            except (subprocess.TimeoutExpired, Exception):
                # tcping failed — fall back to socket
                rtt, alive = _tcp_socket_rtt(host, port, timeout=interval + 2)
        else:
            # No tcping binary — pure socket measurement
            rtt, alive = _tcp_socket_rtt(host, port, timeout=interval + 2)

        count += 1
        jitter = None
        if rtt is not None:
            rtts.append(rtt)
            if prev_rtt is not None:
                delta = abs(rtt - prev_rtt)
                ewma_jitter = ewma_jitter + (delta - ewma_jitter) / 16.0
                jitter = round(ewma_jitter, 2)
            prev_rtt = rtt

        status = f"{C.GREEN}OPEN{C.RESET}" if alive else f"{C.RED}CLOSED{C.RESET}"
        rtt_s = f"{rtt:.2f} ms" if rtt is not None else "N/A"
        jitter_s = f"{jitter:.2f} ms" if jitter is not None else "—"
        avg_s = f"{sum(rtts)/len(rtts):.2f} ms" if rtts else "—"

        tag = f"{host}:{port}"
        print(f"  {C.DIM}{ts()}{C.RESET}  [{tag}] tcping #{count:>4}  "
              f"status={status}  rtt={rtt_s:<10}  jitter={jitter_s:<10}  avg={avg_s}")

        logger.write({
            "target": f"{host}:{port}",
            "probe": "tcping",
            "seq": count,
            "status": "open" if alive else "closed",
            "rtt_ms": rtt if rtt is not None else "",
            "jitter_ms": jitter if jitter is not None else "",
        })

        stop_event.wait(interval)


# ── hping3 probe ─────────────────────────────────────────────────────────────
def run_hping3(host: str, port: int, interval: float, logger: CSVLogger):
    """
    Sends TCP SYN probes via hping3 and streams latency readings.
    """
    print(f"\n{C.BOLD}{C.CYAN}[hping3]{C.RESET} Starting SYN probe → {host}:{port} "
          f"(interval {interval}s)")

    cmd = [
        "sudo", "hping3",
        "-S",                       # SYN flag
        "-p", str(port),            # destination port
        "-i", f"u{int(interval * 1_000_000)}",  # interval in microseconds
        host,
    ]

    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
    except Exception as e:
        print(f"  {C.RED}Failed to start hping3: {e}{C.RESET}")
        return

    prev_rtt = None
    ewma_jitter = 0.0
    seq = 0

    try:
        for line in proc.stdout:
            if stop_event.is_set():
                break
            line = line.strip()
            if not line:
                continue

            # hping3 output: "len=46 ip=... ttl=... ... rtt=12.3 ms"
            rtt_match = re.search(r"rtt=([\d.]+)\s*ms", line)
            flags_match = re.search(r"flags=(\S+)", line)

            if rtt_match:
                seq += 1
                rtt = float(rtt_match.group(1))
                flags = flags_match.group(1) if flags_match else "?"
                jitter = None
                if prev_rtt is not None:
                    delta = abs(rtt - prev_rtt)
                    ewma_jitter = ewma_jitter + (delta - ewma_jitter) / 16.0
                    jitter = round(ewma_jitter, 2)
                prev_rtt = rtt

                jitter_s = f"{jitter:.2f} ms" if jitter is not None else "—"
                color = C.GREEN if "SA" in flags else C.YELLOW
                tag = f"{host}:{port}"
                print(f"  {C.DIM}{ts()}{C.RESET}  [{tag}] hping3 #{seq:>4}  "
                      f"flags={color}{flags}{C.RESET}  rtt={rtt:.2f} ms  jitter={jitter_s}")

                logger.write({
                    "target": f"{host}:{port}",
                    "probe": "hping3",
                    "seq": seq,
                    "status": flags,
                    "rtt_ms": rtt,
                    "jitter_ms": jitter if jitter is not None else "",
                })
    finally:
        proc.terminate()
        proc.wait()


# ── mtr report (periodic) ───────────────────────────────────────────────────
def run_mtr(host: str, port: int, cycle_seconds: int, logger: CSVLogger):
    """
    Runs mtr in TCP report mode periodically and prints the hop table.
    """
    print(f"\n{C.BOLD}{C.CYAN}[mtr]{C.RESET} Running TCP traceroute report → {host}:{port} "
          f"(every {cycle_seconds}s)\n")

    while not stop_event.is_set():
        try:
            proc = subprocess.run(
                [
                    "sudo", "mtr",
                    "--tcp",
                    "--port", str(port),
                    "--report",
                    "--report-cycles", "10",
                    "--no-dns",
                    host,
                ],
                capture_output=True, text=True, timeout=cycle_seconds + 30,
            )
            output = proc.stdout.strip()
            if output:
                tag = f"{host}:{port}"
                print(f"\n{C.BOLD}{'─'*72}{C.RESET}")
                print(f"{C.BOLD}{C.BLUE}[mtr report @ {ts()} → {tag}]{C.RESET}")
                print(f"{C.BOLD}{'─'*72}{C.RESET}")

                for line in output.splitlines():
                    # Colorize loss > 0%
                    loss_match = re.search(r"(\d+\.\d+)%", line)
                    if loss_match:
                        loss = float(loss_match.group(1))
                        if loss > 5:
                            line = f"{C.RED}{line}{C.RESET}"
                        elif loss > 0:
                            line = f"{C.YELLOW}{line}{C.RESET}"
                    print(f"  {line}")

                # Log summary row (last hop = destination)
                # mtr report lines vary across versions, so parse with regex:
                #   "N.|-- IP          Loss%  Snt   Last   Avg  Best  Wrst StDev"
                lines = output.splitlines()
                for l in reversed(lines):
                    # Match a hop line: hop number, IP/host, then numeric fields
                    hop_match = re.match(
                        r'\s*\d+[\.\|]+\s*\S+\s+'          # hop + IP
                        r'([\d.]+)%\s+'                     # loss %
                        r'\d+\s+'                           # Snt
                        r'[\d.]+\s+'                        # Last
                        r'([\d.]+)\s+'                      # Avg
                        r'[\d.]+\s+'                        # Best
                        r'[\d.]+\s+'                        # Wrst
                        r'([\d.]+)',                         # StDev
                        l
                    )
                    if hop_match:
                        logger.write({
                            "target": f"{host}:{port}",
                            "probe": "mtr",
                            "seq": "",
                            "status": f"loss={hop_match.group(1)}%",
                            "rtt_ms": hop_match.group(2),
                            "jitter_ms": hop_match.group(3),
                        })
                        break

                print(f"{C.BOLD}{'─'*72}{C.RESET}\n")

        except subprocess.TimeoutExpired:
            print(f"  {C.YELLOW}[mtr] report timed out, retrying...{C.RESET}")
        except Exception as e:
            print(f"  {C.RED}[mtr] error: {e}{C.RESET}")

        stop_event.wait(cycle_seconds)


# ── Main ─────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Continuous network quality monitor (latency / jitter / loss)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example:\n  sudo python netmon.py 10.0.0.1:443\n"
               "  sudo python netmon.py host1:443 host2:80 --interval 2 --mtr-cycle 60",
    )
    parser.add_argument("targets", nargs="+", metavar="host:port",
                        help="One or more targets as host:port (e.g. example.com:443)")
    parser.add_argument("--interval", type=float, default=1.0,
                        help="Seconds between tcping/hping3 probes (default: 1)")
    parser.add_argument("--mtr-cycle", type=int, default=30,
                        help="Seconds between mtr reports (default: 30)")
    parser.add_argument("--log-dir", type=str, default="./logs",
                        help="Directory for CSV logs (default: ./logs)")
    parser.add_argument("--no-hping", action="store_true",
                        help="Disable hping3 probes")
    parser.add_argument("--no-mtr", action="store_true",
                        help="Disable mtr reports")
    parser.add_argument("--no-tcping", action="store_true",
                        help="Disable tcping probes")

    args = parser.parse_args()

    # Parse targets
    parsed_targets = []
    for t in args.targets:
        if ":" not in t:
            parser.error(f"Invalid target '{t}' — expected host:port format")
        host, port_str = t.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            parser.error(f"Invalid port '{port_str}' in target '{t}'")
        parsed_targets.append((host, port))

    # Validate tools (tcping is optional — socket fallback available)
    if not args.no_tcping:
        ensure_tool("tcping", required=False)
    if not args.no_hping:
        ensure_tool("hping3")
    if not args.no_mtr:
        ensure_tool("mtr")

    # Set up logging
    log_dir = Path(args.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    run_id = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    log_path = log_dir / f"netmon_{run_id}.csv"

    logger = CSVLogger(log_path, ["target", "probe", "seq", "status", "rtt_ms", "jitter_ms"])

    target_strs = [f"{h}:{p}" for h, p in parsed_targets]

    print(f"\n{C.BOLD}{'═'*72}{C.RESET}")
    print(f"{C.BOLD}{C.GREEN}  Network Quality Monitor{C.RESET}")
    print(f"{C.BOLD}{'═'*72}{C.RESET}")
    for tgt in target_strs:
        print(f"  Target:    {C.BOLD}{tgt}{C.RESET}")
    print(f"  Interval:  {args.interval}s (tcping/hping3)  |  {args.mtr_cycle}s (mtr)")
    print(f"  Log file:  {C.DIM}{log_path}{C.RESET}")
    print(f"  Press {C.BOLD}Ctrl+C{C.RESET} to stop.\n")

    # Handle graceful shutdown
    def shutdown(signum, frame):
        print(f"\n{C.YELLOW}[*] Shutting down...{C.RESET}")
        stop_event.set()

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    threads = []

    for host, port in parsed_targets:
        if not args.no_tcping:
            t = threading.Thread(target=run_tcping, args=(host, port, args.interval, logger),
                                 daemon=True, name=f"tcping-{host}:{port}")
            threads.append(t)

        if not args.no_hping:
            t = threading.Thread(target=run_hping3, args=(host, port, args.interval, logger),
                                 daemon=True, name=f"hping3-{host}:{port}")
            threads.append(t)

        if not args.no_mtr:
            t = threading.Thread(target=run_mtr, args=(host, port, args.mtr_cycle, logger),
                                 daemon=True, name=f"mtr-{host}:{port}")
            threads.append(t)

    if not threads:
        print(f"{C.RED}All probes disabled. Nothing to do.{C.RESET}")
        sys.exit(1)

    for t in threads:
        t.start()

    # Wait until stopped
    while not stop_event.is_set():
        stop_event.wait(0.5)

    # Give threads a moment to clean up
    time.sleep(1)
    logger.close()

    print(f"\n{C.GREEN}[✓] Logs saved to: {log_path}{C.RESET}\n")


if __name__ == "__main__":
    main()
