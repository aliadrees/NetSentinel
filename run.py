"""NetSentinel launcher: starts the agents + API and the dashboard with ONE command.

    python run.py                     # live capture (Windows: Administrator terminal + Npcap)
    python run.py --iface "Wi-Fi"     # pick a capture interface
    python run.py --replay my.pcap    # analyse a recorded capture instead of live traffic
    python run.py --no-capture        # API + dashboard only (e.g. to browse stored history)
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import threading
import time
import webbrowser

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)
sys.path.insert(0, ROOT)


def is_admin() -> bool:
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def preflight(args) -> None:
    from netsentinel.config import get_settings
    s = get_settings()
    print("=" * 64 + "\n NetSentinel - Agentic AI Network Intrusion Detection\n" + "=" * 64)
    if not (args.no_capture or args.replay):
        if os.name == "nt" and not os.path.exists(r"C:\Windows\System32\Npcap"):
            print("[!] Npcap not found - install it from https://npcap.com (tick 'WinPcap API-compatible mode').")
        if not is_admin():
            print("[!] Not running as Administrator/root: live packet capture will probably fail.")
    print(f"[i] E-mail alerts : {'configured -> ' + s.admin_email if s.email_configured else 'NOT configured (see .env.example)'}")
    print(f"[i] IP blocking   : {'ENABLED (needs approval per action)' if s.blocking_enabled else 'disabled (dry-run)'}")
    print(f"[i] Database      : {s.db_path}")
    print(f"[i] File watcher  : {'; '.join(s.fim_paths) if s.fim_paths else 'no paths yet (set NS_FIM_PATHS or use the File Integrity page)'}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iface", help="capture interface (see python -m netsentinel.tools.list_interfaces)")
    ap.add_argument("--replay", metavar="PCAP", help="analyse a pcap file instead of live capture")
    ap.add_argument("--no-capture", action="store_true", help="do not capture packets")
    ap.add_argument("--no-dashboard", action="store_true", help="start only the API")
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    if args.iface:
        os.environ["NS_CAPTURE_IFACE"] = args.iface

    import secrets
    from dotenv import load_dotenv
    load_dotenv()
    if not os.environ.get("NS_API_TOKEN"):
        # The dashboard process and the API share a random per-run secret, so nothing else on this machine
        # can talk to the API without it (users must additionally log in).
        os.environ["NS_API_TOKEN"] = secrets.token_urlsafe(32)

    import uvicorn
    from netsentinel.api import create_app
    from netsentinel.config import get_settings
    from netsentinel.logging_setup import setup_logging
    from netsentinel.orchestrator import Orchestrator

    s = get_settings()
    setup_logging(s.log_level, s.log_file)
    preflight(args)
    orch = Orchestrator(s, capture=not args.no_capture and not args.replay, replay=args.replay)
    app = create_app(orch)
    if orch.initial_credentials:
        print("=" * 64 + f"\n FIRST LOGIN (shown once): {orch.initial_credentials}\n"
              " You will be asked to change this password after logging in.\n" + "=" * 64)

    dash = None
    if not args.no_dashboard:
        env = dict(os.environ, NS_API_URL=f"http://{s.api_host}:{s.api_port}",
                   NS_ANCHOR_LATEST="1" if args.replay else "")
        dash = subprocess.Popen([sys.executable, "-m", "streamlit", "run", os.path.join("dashboard", "app.py"),
                                 "--server.port", str(s.dashboard_port), "--server.headless", "true",
                                 "--browser.gatherUsageStats", "false"], env=env)
        url = f"http://localhost:{s.dashboard_port}"
        print(f"[i] Dashboard     : {url}")
        if not args.no_browser:
            threading.Timer(4.0, lambda: webbrowser.open(url)).start()
    print(f"[i] API           : http://{s.api_host}:{s.api_port}/docs\n    Press Ctrl+C to stop.\n")
    try:
        uvicorn.run(app, host=s.api_host, port=s.api_port, log_level="warning")
        print("[DEBUG] Entering Uvicorn server — waiting for requests...")
    finally:
        if dash and dash.poll() is None:
            dash.terminate()
            print("[DEBUG] Uvicorn shutdown — stopping dashboard...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
