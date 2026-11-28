"""Isolated test-lab helper for controlled demonstrations. It ONLY talks to private (RFC1918) or
loopback addresses and refuses everything else, so it cannot be pointed at the internet.

    # machine B (target):   python -m netsentinel.tools.lab serve
    # machine A (attacker): python -m netsentinel.tools.lab normal --target 192.168.1.20 --seconds 30
    #                       python -m netsentinel.tools.lab scan   --target 192.168.1.20 --ports 1-1024

NetSentinel must run on a machine that can SEE this traffic (the target, or a mirror/hub port).
Tip: scan FROM another computer. NetSentinel never offers to block the machine it runs on.
"""
from __future__ import annotations

import argparse
import ipaddress
import random
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]


def resolve_lab_target(host: str) -> str:
    ip = socket.gethostbyname(host)
    if not any(ipaddress.ip_address(ip) in n for n in _PRIVATE):
        sys.exit(f"REFUSED: {ip} is not a private/loopback address. This tool only works inside an isolated lab.")
    return ip


def parse_ports(spec: str) -> list[int]:
    out: list[int] = []
    for part in spec.split(","):
        a, _, b = part.partition("-")
        out += range(int(a), int(b or a) + 1)
    bad = [p for p in out if not 1 <= p <= 65535]
    if bad:
        sys.exit(f"invalid port(s): {bad[:3]}")
    return out


def cmd_serve(a) -> None:
    ports = parse_ports(a.ports)
    stop = threading.Event()

    def listen(p: int) -> None:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((a.bind, p))
        except OSError as ex:
            print(f"  cannot bind {p}: {ex}")
            return
        s.listen(50)
        s.settimeout(1)
        while not stop.is_set():
            try:
                c, _ = s.accept()
                c.sendall(b"NetSentinel lab service\r\n")
                c.close()
            except socket.timeout:
                pass
            except OSError:
                break
    for p in ports:
        threading.Thread(target=listen, args=(p,), daemon=True).start()
    print(f"Lab services listening on {a.bind}: {ports}   (Ctrl+C to stop)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop.set()


def cmd_normal(a) -> None:
    ip, ports = resolve_lab_target(a.target), parse_ports(a.ports)
    end, n = time.time() + a.seconds, 0
    print(f"Generating normal traffic to {ip} ports {ports} for {a.seconds}s ...")
    while time.time() < end:
        try:
            with socket.create_connection((ip, random.choice(ports)), timeout=1) as s:
                s.recv(64)
            n += 1
        except OSError:
            pass
        time.sleep(random.uniform(0.5, 2.0))
    print(f"done: {n} ordinary connections")


def cmd_scan(a) -> None:
    ip, ports = resolve_lab_target(a.target), parse_ports(a.ports)
    print(f"[lab] TCP connect scan of {ip}: {len(ports)} ports at ~{a.rate}/s (authorised isolated test)")
    open_ports: list[int] = []

    def probe(p: int) -> None:
        try:
            with socket.create_connection((ip, p), timeout=0.4):
                open_ports.append(p)
        except OSError:
            pass
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=32) as ex:
        for p in ports:
            ex.submit(probe, p)
            time.sleep(1.0 / a.rate)
    print(f"[lab] finished in {time.time() - t0:.1f}s; open ports: {sorted(open_ports) or 'none'}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="open a few harmless listening ports (run on the target)")
    s.add_argument("--ports", default="8080,8081,8443,9000"); s.add_argument("--bind", default="0.0.0.0")
    n = sub.add_parser("normal", help="low-rate, ordinary-looking connections")
    n.add_argument("--target", required=True); n.add_argument("--ports", default="8080,8081,8443,9000")
    n.add_argument("--seconds", type=int, default=30)
    c = sub.add_parser("scan", help="controlled TCP connect port scan of a lab host")
    c.add_argument("--target", required=True); c.add_argument("--ports", default="1-1024")
    c.add_argument("--rate", type=int, default=200, help="ports per second")
    a = ap.parse_args()
    {"serve": cmd_serve, "normal": cmd_normal, "scan": cmd_scan}[a.cmd](a)


if __name__ == "__main__":
    main()
