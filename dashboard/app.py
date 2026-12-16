"""NetSentinel SOC dashboard (Streamlit). Reads everything from the NetSentinel API, which serves stored
data only: nothing on these pages is simulated or hard-coded."""
from __future__ import annotations
import math
import html
import streamlit.components.v1 as components

from dotenv import load_dotenv
import json
import os
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

import mfa_ui
load_dotenv()

API = (os.getenv("NS_API_URL") or "http://127.0.0.1:8000").strip().rstrip("/")
TOKEN = os.getenv("NS_API_TOKEN", "")
SEV_COLOR = {"Low": "#4fb286", "Medium": "#e3b341", "High": "#f0883e", "Critical": "#f85149"}
SEVS = ["Critical", "High", "Medium", "Low"]
TEAL, MUTED, TEXT, PANEL, LINE = "#36d1c4", "#7f90a8", "#dbe5f3", "#0e1626", "#1b2a44"
PAGES = ["Security Overview", "Live Network Monitoring", "Threat Detection", "AI Agent Activity",
         "Security Incidents", "Email Notifications", "Response Management", "File Integrity",
         "Network Analytics", "Sysmon & Endpoint", "Reports and Logs", "Security Settings", "System Settings"]

st.set_page_config(page_title="NetSentinel SOC", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
st.markdown(f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');
html, body, [class*="css"], .stMarkdown, .stButton button {{ font-family: 'Manrope', sans-serif; }}
.block-container {{ padding-top: 1.4rem; max-width: 1500px; }}
section[data-testid="stSidebar"] {{ background: #060a12; border-right: 1px solid {LINE}; }}
h1, h2, h3 {{ letter-spacing: -0.01em; font-weight: 600; }}
.ns-kpi {{ background: {PANEL}; border: 1px solid {LINE}; border-radius: 6px; padding: 12px 16px; min-height: 92px; }}
.ns-kpi .v {{ font-size: 1.9rem; font-weight: 700; line-height: 1.15; }}
.ns-kpi .l {{ color: {MUTED}; font-size: 0.82rem; }}
.ns-kpi .s {{ color: {MUTED}; font-size: 0.75rem; margin-top: 2px; }}
.ns-banner {{ border-radius: 6px; padding: 18px 22px; border: 1px solid {LINE}; border-left-width: 8px; background: {PANEL}; margin-bottom: 14px; }}
.ns-banner .t {{ font-size: 1.5rem; font-weight: 700; }}
.ns-banner .d {{ color: {MUTED}; margin-top: 4px; }}
.ns-badge {{ display:inline-block; padding: 1px 10px; border-radius: 3px; font-weight: 600; font-size: .8rem; color:#0a0f1a; }}
.ns-mono {{ font-family: 'JetBrains Mono', monospace; font-size: .85rem; }}
.ns-card {{ background: {PANEL}; border: 1px solid {LINE}; border-radius: 6px; padding: 14px 16px; }}
.ns-dot {{ display:inline-block; width:9px; height:9px; border-radius:50%; margin-right:8px; }}
</style>""", unsafe_allow_html=True)


# ------------------------------------------------------------------ helpers
def _headers() -> dict:
    h = {"X-API-Key": TOKEN} if TOKEN else {}
    if st.session_state.get("token"):
        h["X-Session-Token"] = st.session_state["token"]
    return h


def _session_expired() -> None:
    """The API says our session is gone (timeout / password change / restart): back to the login page."""
    for k in ("token", "username", "role", "must_change"):
        st.session_state.pop(k, None)
    st.session_state["login_msg"] = "Your session expired. Please log in again."
    st.rerun()


def get(path: str, default=None, **params):
    try:
        r = requests.get(API + path, params={k: v for k, v in params.items() if v is not None},
                         headers=_headers(), timeout=60)
        if r.status_code == 401 and st.session_state.get("token"):
            _session_expired()
        r.raise_for_status()
        return r.json()
    except Exception as ex:
        if type(ex).__name__ in ("RerunException", "StopException"):
            raise
        st.session_state["api_error"] = str(ex)
        return default


def send(method: str, path: str, body: dict | None = None):
    try:
        r = requests.request(method, API + path, json=body or {}, headers=_headers(), timeout=60)
        if r.status_code == 401 and st.session_state.get("token") and not path.startswith("/api/auth/"):
            _session_expired()
        if r.status_code >= 400:
            try:
                return False, r.json().get("detail", r.text)
            except ValueError:
                return False, r.text
        return True, r.json()
    except Exception as ex:
        if type(ex).__name__ in ("RerunException", "StopException"):
            raise
        return False, str(ex)


def ts(s) -> str:
    if not s:
        return ""

    try:
        dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=ZoneInfo("UTC"))

        return dt.astimezone(ZoneInfo("Asia/Karachi")).strftime("%Y-%m-%d %H:%M:%S PKT")

    except (ValueError, TypeError):
        return str(s)


def df_of(rows, cols=None, rename=None) -> pd.DataFrame:
    d = pd.DataFrame(rows or [])
    if cols and not d.empty:
        d = d[[c for c in cols if c in d.columns]]
    for c in d.columns:
        if c in ("timestamp", "created_at", "updated_at", "sent_at", "last_seen", "executed_at", "window_start", "window_end", "last_activity"):
            d[c] = d[c].map(ts)
    return d.rename(columns=rename or {})


def table(d: pd.DataFrame, height: int | None = None) -> None:
    if d.empty:
        st.caption("No records yet.")
    else:
        if height is None:
            st.dataframe(
                d,
                width="stretch",
                hide_index=True
            )
        else:
            st.dataframe(
                d,
                width="stretch",
                hide_index=True,
                height=height
            )

def badge(sev: str) -> str:
    return f'<span class="ns-badge" style="background:{SEV_COLOR.get(sev, MUTED)}">{sev}</span>'


def kpi(col, label: str, value, sub: str = "", color: str = TEXT) -> None:
    col.markdown(f'<div class="ns-kpi"><div class="l">{label}</div><div class="v" style="color:{color}">{value}</div>'
                 f'<div class="s">{sub}</div></div>', unsafe_allow_html=True)


def style(fig, h: int = 300):
    fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=h,
                      margin=dict(l=8, r=8, t=28, b=8), font=dict(family="Manrope", color=TEXT, size=12),
                      legend=dict(orientation="h", y=-0.2))
    fig.update_xaxes(gridcolor=LINE, zeroline=False)
    fig.update_yaxes(gridcolor=LINE, zeroline=False)
    return fig


def human_bytes(n: float) -> str:
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB"



def get_bytes(path: str):
    """Fetch binary content (camera preview JPEG) from the API; None when unavailable."""
    try:
        r = requests.get(API + path, headers=_headers(), timeout=5)
        return r.content if r.status_code == 200 and r.content else None
    except Exception:
        return None


class _Ctx:
    """What the USB + face UI needs from this app (kept in one place so mfa_ui stays decoupled)."""
    get = staticmethod(get)
    send = staticmethod(send)
    get_bytes = staticmethod(get_bytes)
    df_of = staticmethod(df_of)
    table = staticmethod(table)
    kpi = staticmethod(kpi)


# ------------------------------------------------------------------ login gate
def login_page() -> None:
    _, mid, _ = st.columns([1, 1.2, 1])
    with mid:
        st.markdown("## 🛡️ NetSentinel")
        st.caption("Sign in to the security operations dashboard")
        if st.session_state.get("login_msg"):
            st.warning(st.session_state.pop("login_msg"))

        # Recovery login + password form render BEFORE any fragment, so they are always visible
        mfa_ui.recovery_form(_Ctx)
        with st.form("login"):
            user = st.text_input("Username")
            pw = st.text_input("Password", type="password")
            if st.form_submit_button("Log in", type="primary", width="stretch"):
                if not user or not pw:
                    st.error("Enter your username and password.")
                else:
                    ok, res = send("POST", "/api/auth/login", {"username": user, "password": pw})
                    if ok:
                        st.session_state.update(token=res["token"], username=res["username"], role=res["role"],
                                                must_change=res.get("must_change_password", False))
                        st.rerun()
                    else:
                        st.error(str(res))

        # USB + face panel with auto-re-runs via fragment (every 0.5 s), so the polling loop
        # does not cause a full-page rerun or interrupt recovery-code / password input.
        @st.fragment(run_every=0.5)
        def usb_panel():
            mfa_ui.login_panel(_Ctx)
            # The fragment auto-reruns every 0.5 s via run_every; login_panel returns True while
            # polling is in progress and False when auth completes. No explicit st.rerun() needed.

        usb_panel()


def change_password_form(forced: bool = False) -> None:
    with st.form("chpw"):
        cur = st.text_input("Current password", type="password")
        new = st.text_input("New password (8+ chars, upper + lower case, a digit)", type="password")
        new2 = st.text_input("Repeat new password", type="password")
        if st.form_submit_button("Change password", type="primary"):
            if new != new2:
                st.error("The new passwords do not match.")
            else:
                ok, res = send("POST", "/api/auth/change-password", {"current_password": cur, "new_password": new})
                if ok:
                    for k in ("token", "username", "role", "must_change"):
                        st.session_state.pop(k, None)
                    st.session_state["login_msg"] = "Password changed. Please log in with the new password."
                    st.rerun()
                else:
                    st.error(str(res))


if not st.session_state.get("token"):
    login_page()
    st.stop()
if st.session_state.get("must_change"):
    st.markdown("## Set a new password")
    st.info("You are using a temporary password. Choose your own before continuing.")
    change_password_form(forced=True)
    st.stop()

# ------------------------------------------------------------------ sidebar
st.sidebar.markdown("### 🛡️ NetSentinel")
st.sidebar.caption("Agentic AI intrusion detection")
st.sidebar.markdown(f"👤 **{st.session_state.get('username', '')}** ({st.session_state.get('role', '')})")
if st.sidebar.button("Log out"):
    send("POST", "/api/auth/logout")
    for k in ("token", "username", "role", "must_change"):
        st.session_state.pop(k, None)
    st.rerun()
with st.sidebar.expander("Change password"):
    change_password_form()
page = st.sidebar.radio("Navigation", PAGES, label_visibility="collapsed")
minutes = st.sidebar.select_slider("Time window (minutes)", [5, 15, 30, 60, 180, 720], value=15)
default_anchor = bool(os.getenv("NS_ANCHOR_LATEST"))
anchor = "latest" if st.sidebar.checkbox("Anchor to newest event (replay mode)", value=default_anchor) else None
auto = st.sidebar.toggle("Auto-refresh", value=page not in ("System Settings", "Reports and Logs", "Security Settings"))
every = st.sidebar.slider("Refresh every (s)", 2, 30, 5, disabled=not auto)

status = get("/api/status")
if status is None:
    st.error(f"Cannot reach the NetSentinel API at {API}. Start everything with `python run.py`. "
             f"({st.session_state.get('api_error', '')})")
    st.stop()
agents = status["agents"]
st.sidebar.markdown("---")
for name, a in agents.items():
    colr = "#4fb286" if a.get("running") else "#f85149"
    st.sidebar.markdown(f'<span class="ns-dot" style="background:{colr}"></span>{name.replace("_", " ")}', unsafe_allow_html=True)
st.sidebar.caption("All times UTC. Data shown is read from the SQLite database.")


# ------------------------------------------------------------------ pages
def p_overview():
    ov = get("/api/overview", minutes=minutes, anchor=anchor) or {}
    sev = ov.get("open_by_severity", {})
    if sev.get("Critical"):
        tone, title = SEV_COLOR["Critical"], "Active critical incident"
    elif sev.get("High"):
        tone, title = SEV_COLOR["High"], "High-severity activity detected"
    elif sev.get("Medium"):
        tone, title = SEV_COLOR["Medium"], "Suspicious activity under watch"
    else:
        tone, title = TEAL, "No open threats"
    mon = agents["monitoring"]
    cap = ("Capturing live traffic" if mon.get("running") else "Capture is NOT running")
    detail = f"{cap}  |  last packet stored: {ts(ov.get('last_event')) or 'none yet'} UTC  |  {ov.get('events_total', 0):,} events in database"
    st.markdown(f'<div class="ns-banner" style="border-left-color:{tone}"><div class="t" style="color:{tone}">{title}</div>'
                f'<div class="d">{detail}</div></div>', unsafe_allow_html=True)
    if mon.get("error"):
        st.error(f"Packet capture failed: {mon['error']}. On Windows install Npcap and run the terminal as Administrator, "
                 f"or start with `python run.py --replay file.pcap`.")
    c = st.columns(6)
    kpi(c[0], f"Packets (last {minutes} min)", f"{ov.get('window_packets', 0):,}", human_bytes(ov.get("window_bytes", 0)))
    kpi(c[1], "Open incidents", ov.get("open_incidents", 0), f"{ov.get('incidents_total', 0)} total")
    kpi(c[2], "Critical + High", sev.get("Critical", 0) + sev.get("High", 0), "open",
        SEV_COLOR["Critical"] if sev.get("Critical") else TEXT)
    em = ov.get("emails", {})
    kpi(c[3], "Alert e-mails sent", em.get("Sent", 0), f"{em.get('Failed', 0)} failed, {em.get('Suppressed', 0)} suppressed")
    kpi(c[4], "Awaiting approval", ov.get("pending_approvals", 0), "response actions")
    kpi(c[5], "Active blocks", ov.get("active_blocks", 0), "firewall rules")
    l, r = st.columns([2, 1])
    with l:
        st.subheader("Traffic")
        d = df_of(get("/api/traffic", [], minutes=minutes, bucket_s=10 if minutes <= 30 else 60, anchor=anchor))
        if d.empty:
            st.info("No traffic stored in this window yet.")
        else:
            f = px.area(d, x="time", y="packets", color_discrete_sequence=[TEAL])
            st.plotly_chart(style(f, 280),width="stretch")
    with r:
        st.subheader("Open incidents by severity")
        vals = [sev.get(s, 0) for s in SEVS]
        if sum(vals) == 0:
            st.info("No open incidents.")
        else:
            f = go.Figure(go.Pie(labels=SEVS, values=vals, hole=0.62, marker=dict(colors=[SEV_COLOR[s] for s in SEVS]), sort=False))
            st.plotly_chart(style(f, 280), width="stretch")
    a, b = st.columns(2)
    with a:
        st.subheader("Suspicious IPs")
        table(df_of(get("/api/suspicious-ips", []), ["src_ip", "severity", "max_score", "category", "incidents", "last_seen"]))
    with b:
        st.subheader("Latest incidents")
        table(df_of(get("/api/incidents", [], limit=8), ["created_at", "incident_id", "src_ip", "category", "severity", "status"]))




def p_live():
    mon = agents["monitoring"]

    # ---------------------------------------------------------
    # Capture KPIs
    # ---------------------------------------------------------
    c = st.columns(5)

    kpi(
        c[0], "Capture",
        "running" if mon.get("running") else "stopped",
        mon.get("error") or "",
        TEAL if mon.get("running") else SEV_COLOR["Critical"]
    )

    kpi(
        c[1], "Packets captured",
        f"{mon.get('captured', 0):,}",
        f"{mon.get('stored', 0):,} stored"
    )

    kpi(
        c[2], "Dropped (overload)",
        f"{mon.get('dropped', 0):,}",
        "queue overflow only"
    )

    kpi(
        c[3], "Rate",
        f"{mon.get('packets_per_s', 0)}/s",
        f"uptime {mon.get('uptime_s', 0)} s"
    )

    kpi(
        c[4], "Data seen",
        human_bytes(mon.get("bytes", 0)),
        "headers + lengths only"
    )

    st.caption(
        "Only packet headers are recorded; payloads are never stored "
        "and encrypted content cannot be inspected."
    )

    # ---------------------------------------------------------
    # Traffic charts
    # ---------------------------------------------------------
    l, r = st.columns([2, 1])

    d = df_of(
        get(
            "/api/traffic", [],
            minutes=minutes,
            bucket_s=10 if minutes <= 30 else 60,
            anchor=anchor
        )
    )

    with l:
        st.subheader("Packets and bytes over time")

        if d.empty:
            st.info("No traffic stored in this window yet.")
        else:
            f = go.Figure()

            f.add_trace(go.Scatter(
                x=d["time"],
                y=d["packets"],
                name="Packets",
                line=dict(color=TEAL)
            ))

            f.add_trace(go.Scatter(
                x=d["time"],
                y=d["bytes"],
                name="Bytes",
                yaxis="y2",
                line=dict(color="#e3b341")
            ))

            f.update_layout(
                yaxis2=dict(
                    overlaying="y",
                    side="right",
                    showgrid=False
                )
            )

            st.plotly_chart(
                style(f, 300),
                width="stretch"
            )

    with r:
        st.subheader("Protocols")

        p = df_of(
            get("/api/protocols", [], minutes=minutes, anchor=anchor)
        )

        if p.empty:
            st.info("No protocol records available.")
        else:
            st.plotly_chart(
                style(
                    px.pie(
                        p,
                        names="protocol",
                        values="packets",
                        hole=0.55
                    ),
                    300
                ),
                width="stretch"
            )

   
    # ---------------------------------------------------------
    # Fetch actual stored packet events
    # ---------------------------------------------------------
    st.divider()
    st.subheader("Live Network Activity")

    n = st.slider(
        "Packet table rows",
        20, 500, 100, 20,
        key="live_packet_rows"
    )

    # Table and network map: latest records, maximum API limit 1000
    packet_rows = get("/api/events", [], limit=n)

    if not isinstance(packet_rows, list):
        packet_rows = []

    valid_packets = [
        p for p in packet_rows
        if isinstance(p, dict)
        and p.get("src_ip")
        and p.get("dst_ip")
    ]

    # Dedicated endpoint: all records from the last 60 seconds
    detector_rows = get(
        "/api/events/recent",
        [],
        seconds=60
    )

    if not isinstance(detector_rows, list):
        detector_rows = []

    detector_valid_packets = [
        p for p in detector_rows
        if isinstance(p, dict)
        and p.get("src_ip")
        and p.get("dst_ip")
    ]

    
    # ---------------------------------------------------------
    # NETWORK THREAT DETECTION - PROFESSIONAL SOC VIEW
    # ---------------------------------------------------------
    st.divider()
    st.subheader("Network Threat Detection")
    st.caption(
        "Unified view of rule-based and machine-learning "
        "detections generated by the NetSentinel Detection Engine."
    )

    detector_rows = get("/api/detections", [], limit=200)

    if not isinstance(detector_rows, list):
        detector_rows = []

    # Prepare detection records
    detections = []

    for alert in detector_rows:
        if not isinstance(alert, dict):
            continue

        details = alert.get("details") or {}

        if isinstance(details, str):
            try:
                import json
                details = json.loads(details)
            except (ValueError, TypeError):
                details = {}

        if not isinstance(details, dict):
            details = {}

        category = str(alert.get("category") or "Unknown")
        detector = str(alert.get("detector") or "Unknown")
        source_ip = str(alert.get("src_ip") or "Unknown")

        try:
            score = float(alert.get("score") or 0)
        except (ValueError, TypeError):
            score = 0.0

        detections.append({
            "Category": category,
            "Source IP": source_ip,
            "Target IP": (
                details.get("target_ip")
                or details.get("dst_ip")
                or "Not specified"
            ),
            "Detector": detector,
            "Score": score,
            "Timestamp": str(alert.get("timestamp") or "Unknown"),
            "Details": details
        })

    if detections:

        # Summary metrics
        ml_count = sum(
            "ml" in item["Detector"].lower()
            or "machine" in item["Detector"].lower()
            for item in detections
        )
        rule_count = len(detections) - ml_count
        unique_sources = len(set(
            item["Source IP"] for item in detections
        ))

        st.markdown("### Threat Overview")

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Total Detections", len(detections))
        c2.metric("ML Detections", ml_count)
        c3.metric("Rule-Based", rule_count)
        c4.metric("Unique Sources", unique_sources)

        st.divider()

        # Filters
        st.markdown("### Detection History")

        f1, f2 = st.columns(2)

        with f1:
            detection_filter = st.selectbox(
                "Detection Type",
                ["All", "Machine Learning", "Rule-Based"]
            )

        with f2:
            category_options = ["All"] + sorted(set(
                item["Category"] for item in detections
            ))

            category_filter = st.selectbox(
                "Threat Category",
                category_options
            )

        filtered = detections

        if detection_filter == "Machine Learning":
            filtered = [
                item for item in filtered
                if "ml" in item["Detector"].lower()
                or "machine" in item["Detector"].lower()
            ]

        elif detection_filter == "Rule-Based":
            filtered = [
                item for item in filtered
                if not (
                    "ml" in item["Detector"].lower()
                    or "machine" in item["Detector"].lower()
                )
            ]

        if category_filter != "All":
            filtered = [
                item for item in filtered
                if item["Category"] == category_filter
            ]

        st.caption(
            f"Showing {len(filtered)} of {len(detections)} detections"
        )

        # Clean table
        table_rows = [
            {
                "Threat": item["Category"],
                "Source IP": item["Source IP"],
                "Target IP": item["Target IP"],
                "Detector": item["Detector"],
                "Score": round(item["Score"], 3),
                "Timestamp": item["Timestamp"]
            }
            for item in filtered
        ]

        st.dataframe(
            table_rows,
            use_container_width=True,
            hide_index=True
        )

        # Expandable investigation records
        with st.expander("View Detection Evidence", expanded=False):

            for index, item in enumerate(filtered[:30], start=1):
                with st.container(border=True):
                    st.markdown(
                        f"**{index}. {item['Category']}**"
                    )

                    a, b, c = st.columns(3)
                    a.metric("Detection Score", f"{item['Score']:.3f}")
                    b.write("**Source IP**")
                    b.write(item["Source IP"])
                    c.write("**Target IP**")
                    c.write(item["Target IP"])

                    st.caption(
                        f"Detector: {item['Detector']} | "
                        f"Time: {item['Timestamp']}"
                    )

                    if item["Details"]:
                        st.json(item["Details"])

    else:
        st.info(
            "No detections recorded yet. "
            "Network monitoring is running independently."
        )
    
  
    # ---------------------------------------------------------
    # TCP SYN ATTACK ANIMATION PANEL
    # ---------------------------------------------------------
    st.divider()
    st.subheader("TCP SYN Attack Visualization")

    syn_alerts = [
        item for item in detections
        if "tcp syn" in item["Category"].lower()
    ]

    # Count actual SYN packets from recent stored events
    syn_packets = []

    for packet in detector_valid_packets:
        protocol = str(packet.get("protocol", "")).upper()
        flags = str(
            packet.get("flags")
            or packet.get("tcp_flags")
            or ""
        ).upper()

        if protocol == "TCP" and flags in ("S", "SYN"):
            syn_packets.append(packet)

    # Consider an alert active only for 15 seconds
    active_syn_alerts = []
    now = datetime.now(ZoneInfo("UTC"))

    for item in syn_alerts:
        try:
            timestamp = str(item["Timestamp"])
            alert_time = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )

            if alert_time.tzinfo is None:
                alert_time = alert_time.replace(
                    tzinfo=ZoneInfo("UTC")
                )

            age = (now - alert_time).total_seconds()

            if 0 <= age <= 15:
                active_syn_alerts.append(item)

        except (ValueError, TypeError, KeyError):
            continue

    attack_detected = bool(active_syn_alerts)

    if attack_detected:
        latest = max(
            active_syn_alerts,
            key=lambda item: item["Timestamp"]
        )

        attacker = html.escape(str(latest["Source IP"]))
        target = html.escape(str(latest["Target IP"]))

        syn_status_label = "TCP SYN PORT SCAN DETECTED"
        status_color = "#ff4141"
        animation_class = "syn-active"

    else:
        attacker = "Monitoring network"
        target = "Protected endpoints"

        syn_status_label = "NO ACTIVE TCP SYN ATTACK"
        status_color = "#22c55e"
        animation_class = "syn-monitor"

    st.html(
        f"""
        <style>
        .syn-panel {{
            background: linear-gradient(120deg,#101827,#1b1725);
            border: 1px solid {status_color};
            border-radius: 14px;
            padding: 22px;
            color: white;
            overflow: hidden;
        }}

        .syn-status {{
            color: {status_color};
            font-weight: 800;
            letter-spacing: 1px;
            text-align: center;
            font-size: 19px;
            animation: syn-pulse 1.4s infinite;
        }}

        .syn-lane {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin: 35px 5px;
            gap: 15px;
        }}

        .syn-node {{
            background: #263449;
            border: 2px solid {status_color};
            border-radius: 12px;
            padding: 16px 10px;
            text-align: center;
            min-width: 115px;
            z-index: 2;
        }}

        .syn-track {{
            position: relative;
            height: 5px;
            background: #46546a;
            flex: 1;
            border-radius: 10px;
        }}

        .syn-dot {{
            position: absolute;
            top: -5px;
            width: 14px;
            height: 14px;
            border-radius: 50%;
            background: {status_color};
            box-shadow: 0 0 12px {status_color};
            animation: syn-move 2s linear infinite;
        }}

        .syn-dot:nth-child(2) {{
            animation-delay: .5s;
        }}

        .syn-dot:nth-child(3) {{
            animation-delay: 1s;
        }}

        .syn-dot:nth-child(4) {{
            animation-delay: 1.5s;
        }}

        @keyframes syn-move {{
            from {{ left: 0%; }}
            to {{ left: 95%; }}
        }}

        @keyframes syn-pulse {{
            50% {{ opacity: .45; }}
        }}

        .syn-info {{
            text-align: center;
            color: #a9b9ce;
            font-size: 13px;
        }}
        </style>

        <div class="syn-panel">
            <div class="syn-status">{syn_status_label}</div>

            <div class="syn-lane">
                <div class="syn-node">
                    <div>ATTACKER</div>
                    <small>{attacker}</small>
                </div>

                <div class="syn-track">
                    <span class="syn-dot"></span>
                    <span class="syn-dot"></span>
                    <span class="syn-dot"></span>
                    <span class="syn-dot"></span>
                </div>

                <div class="syn-node">
                    <div>TARGET</div>
                    <small>{target}</small>
                </div>
            </div>

            <div class="syn-info">
                TCP SYN packet visualization · NetSentinel IDS
            </div>
        </div>
        """
    )

    m1, m2, m3 = st.columns(3)

    m1.metric(
        "Recent SYN Records",
        len(syn_packets)
    )

    m2.metric(
        "SYN Scan Alerts (15s)",
        len(active_syn_alerts)
    )

    m3.metric(
        "Detection Status",
        "ATTACK" if attack_detected else "MONITORING"
    )




    # ---------------------------------------------------------
    # Animated network map
    # ---------------------------------------------------------
    st.divider()
    st.subheader("Animated Network Map")

    monitor_status = (status.get("agents") or {}).get("monitoring", {})
    capture_running = bool(monitor_status.get("running"))
    capture_source = monitor_status.get("source", "UNKNOWN")
    capture_is_live = capture_running and capture_source == "LIVE INTERFACE"
    recent_packets = detector_valid_packets
    stored_packets = valid_packets
    map_packets = recent_packets if recent_packets else stored_packets

    # Suspicious IPs are derived from persisted incidents, not guessed by the map.
    suspicious_rows = get("/api/suspicious-ips", [])
    if not isinstance(suspicious_rows, list):
        suspicious_rows = []
    suspicious_ips = {
        str(row.get("src_ip"))
        for row in suspicious_rows
        if isinstance(row, dict) and row.get("src_ip")
    }

    if recent_packets and capture_is_live:
        map_mode = "LIVE CAPTURE"
        mode_color = "#36d1c4"
    elif recent_packets and capture_source == "PCAP REPLAY":
        map_mode = "PCAP REPLAY"
        mode_color = "#e3b341"
    elif recent_packets:
        map_mode = "RECENT CAPTURE DATA"
        mode_color = "#e3b341"
    elif stored_packets:
        map_mode = "STORED DATA REPLAY"
        mode_color = "#e3b341"
    else:
        map_mode = "WAITING FOR PACKETS" if capture_running else "CAPTURE STOPPED"
        mode_color = "#36d1c4" if capture_running else "#f85149"

    st.markdown(
        f'<div style="padding:10px 14px;border:1px solid {mode_color};'
        f'border-radius:9px;background:#0b1727;color:{mode_color};font-weight:700">'
        f'● {map_mode}</div>',
        unsafe_allow_html=True
    )
    st.caption(
        "Live status comes from the local capture agent. The map animates stored packet records; "
        "it does not create traffic. When live packets are unavailable, older records are labelled replay."
    )

    map_kpis = st.columns(4)
    map_kpis[0].metric("Packets in last 60 sec", len(recent_packets))
    map_kpis[1].metric("Packets captured (session)", int(monitor_status.get("captured", 0) or 0))
    map_kpis[2].metric("Packets stored (session)", int(monitor_status.get("stored", 0) or 0))
    map_kpis[3].metric("Suspicious source IPs", len(suspicious_ips))

    if auto:
        st.caption(f"Dashboard refresh is ON (every {every} seconds). New packet records appear after the next refresh.")
    else:
        st.warning("Auto-refresh is OFF. Turn it on in the sidebar to update the map automatically.")

    if not map_packets:
        st.info(
            "No packet records are available yet. Start local packet capture and generate normal network activity."
        )
    else:
        recent = map_packets[:40]
        endpoints = []
        for packet in recent:
            for ip in (packet["src_ip"], packet["dst_ip"]):
                if ip not in endpoints:
                    endpoints.append(ip)
        endpoints = endpoints[:12]

        visible_packets = [
            packet for packet in recent
            if packet["src_ip"] in endpoints and packet["dst_ip"] in endpoints
        ]

        if not visible_packets:
            st.info("Not enough distinct endpoints to draw a network map.")
        else:
            width, height = 960, 480
            cx, cy, radius = width / 2, height / 2, 175
            positions = {}
            for idx, ip in enumerate(endpoints):
                angle = -math.pi / 2 + (2 * math.pi * idx / max(len(endpoints), 1))
                positions[ip] = (
                    cx + radius * math.cos(angle),
                    cy + radius * math.sin(angle)
                )

            svg_parts = [f"""
                <svg xmlns="http://www.w3.org/2000/svg"
                     viewBox="0 0 {width} {height}" width="100%" height="480">
                    <defs>
                        <filter id="glow">
                            <feGaussianBlur stdDeviation="3" result="blur"/>
                            <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
                        </filter>
                    </defs>
                    <rect width="100%" height="100%" rx="12" fill="#080f1d"/>
                    <circle cx="{cx}" cy="{cy}" r="175" fill="none"
                            stroke="#1b2a44" stroke-dasharray="5 8"/>
                    <circle cx="{cx}" cy="{cy}" r="110" fill="none"
                            stroke="#15253a" stroke-dasharray="3 9"/>
                    <text x="{cx}" y="32" text-anchor="middle"
                          fill="#8ba3c2" font-size="15">OBSERVED PACKET FLOWS</text>
            """]

            protocol_colors = {
                "TCP": "#36d1c4", "UDP": "#e3b341", "ICMP": "#f0883e",
                "ICMPv6": "#a78bfa", "ARP": "#60a5fa", "OTHER": "#a1a1aa"
            }

            for packet in visible_packets:
                src, dst = packet["src_ip"], packet["dst_ip"]
                x1, y1 = positions[src]
                x2, y2 = positions[dst]
                edge_color = "#f85149" if src in suspicious_ips else "#29415d"
                svg_parts.append(
                    f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                    f'stroke="{edge_color}" stroke-width="2" opacity="0.75"/>'
                )

            for idx, packet in enumerate(visible_packets):
                src, dst = packet["src_ip"], packet["dst_ip"]
                x1, y1 = positions[src]
                x2, y2 = positions[dst]
                color = "#f85149" if src in suspicious_ips else protocol_colors.get(
                    str(packet.get("protocol", "OTHER")), "#a1a1aa"
                )
                svg_parts.append(f"""
                    <circle r="4.5" fill="{color}" filter="url(#glow)">
                        <animateMotion dur="{2.5 + (idx % 4) * 0.4:.1f}s"
                            begin="{(idx % 12) * 0.15:.2f}s"
                            repeatCount="indefinite"
                            path="M {x1:.1f},{y1:.1f} L {x2:.1f},{y2:.1f}"/>
                    </circle>
                """)

            for ip, (x, y) in positions.items():
                safe_ip = html.escape(str(ip))
                is_suspicious = ip in suspicious_ips
                node_color = "#f85149" if is_suspicious else "#36d1c4"
                node_fill = "#3b1720" if is_suspicious else "#102b3c"
                svg_parts.append(f"""
                    <circle cx="{x:.1f}" cy="{y:.1f}" r="13"
                            fill="{node_fill}" stroke="{node_color}" stroke-width="2"/>
                    <circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="{node_color}"/>
                    <text x="{x:.1f}" y="{y + 30:.1f}" text-anchor="middle"
                          fill="#dbe5f3" font-size="12" font-family="monospace">{safe_ip}</text>
                """)

            svg_parts.append("</svg>")
            components.html("".join(svg_parts), height=490, scrolling=False)

            # Explicit IP-pair view, aggregated from the same observed packet records.
            connection_counts = {}
            for packet in visible_packets:
                key = (
                    str(packet["src_ip"]),
                    str(packet["dst_ip"]),
                    str(packet.get("protocol") or "OTHER")
                )
                connection_counts[key] = connection_counts.get(key, 0) + 1
            connection_rows = [
                {
                    "Source IP": src,
                    "Destination IP": dst,
                    "Protocol": protocol,
                    "Packets": count,
                    "Source Status": "SUSPICIOUS" if src in suspicious_ips else "Normal"
                }
                for (src, dst, protocol), count in sorted(
                    connection_counts.items(), key=lambda item: item[1], reverse=True
                )
            ]
            st.markdown("**Observed Source → Destination Connections**")
            st.dataframe(pd.DataFrame(connection_rows), width="stretch", hide_index=True)

            st.caption(
                f"Showing {len(visible_packets)} actual packet records across {len(endpoints)} endpoints. "
                f"{len(suspicious_ips)} source IP(s) with recorded incidents are highlighted red."
            )
            st.markdown(
                '<span style="color:#36d1c4">● Normal TCP</span> &nbsp; '
                '<span style="color:#e3b341">● UDP</span> &nbsp; '
                '<span style="color:#f0883e">● ICMP</span> &nbsp; '
                '<span style="color:#a78bfa">● ICMPv6</span> &nbsp; '
                '<span style="color:#60a5fa">● ARP</span> &nbsp; '
                '<span style="color:#f85149">● Suspicious source</span>',
                unsafe_allow_html=True
            )

    # ---------------------------------------------------------
    # Live packet table
    # ---------------------------------------------------------
    st.divider()
    st.subheader("Live Packet Table")

    if not valid_packets:
        st.info("No stored packets available.")

    else:
        packet_table = df_of(
            valid_packets[:n],
            [
                "timestamp",
                "src_ip",
                "src_port",
                "dst_ip",
                "dst_port",
                "protocol",
                "tcp_flags",
                "length"
            ],
            rename={
                "timestamp": "Timestamp (PKT)",
                "src_ip": "Source IP",
                "src_port": "Source Port",
                "dst_ip": "Destination IP",
                "dst_port": "Destination Port",
                "protocol": "Protocol",
                "tcp_flags": "TCP Flags",
                "length": "Packet Size (Bytes)"
            }
        )

        table(packet_table, 420)

        st.caption(
            f"Displaying {len(packet_table)} actual stored packet records. "
            "Empty ports are normal for protocols such as ICMP and ARP."
        )



def p_threats():
    det = agents["threat_detection"]
    s = get("/api/settings") or {}
    c = st.columns(4)
    kpi(c[0], "Events analysed", f"{det.get('events_analyzed', 0):,}")
    kpi(c[1], "Detections raised", f"{det.get('detections', 0):,}")
    trained = det.get("model_trained")
    kpi(c[2], "Isolation Forest", "trained" if trained else "learning", f"{det.get('trained_on_windows', '')} windows" if trained else
        f"{det.get('clean_windows_collected', 0)}/{det.get('windows_needed', 0)} clean windows", TEAL if trained else "#e3b341")
    kpi(c[3], "Tracked sources", det.get("tracked_sources", 0))
    st.caption("Rules: port scan (fast + slow window), host/ping/ARP sweep, repeated connection attempts, traffic volume. "
               "Isolation Forest learns this network's normal behaviour from windows in which no rule fired; ML alone is capped at Medium.")
    d = get("/api/detections", [], limit=500)
    dd = df_of(d)
    l, r = st.columns([2, 1])
    with l:
        st.subheader("Threat scores over time")
        if dd.empty:
            st.info("No detections yet.")
        else:
            dd["time"] = pd.to_datetime(dd["timestamp"].str.replace(" PKT", "", regex=False))   # df_of() adds the PKT label
            f = px.scatter(dd, x="time", y="score", color="detector", hover_data=["src_ip", "category"])
            f.update_traces(marker=dict(size=9))
            f.add_hline(y=0.65, line_dash="dot", line_color=SEV_COLOR["High"], annotation_text="High")
            st.plotly_chart(style(f, 320), width="stretch")
    with r:
        st.subheader("Detections by type")
        if not dd.empty:
            cnt = dd.groupby("category").size().reset_index(name="count")
            st.plotly_chart(style(px.bar(cnt, x="count", y="category", orientation="h", color_discrete_sequence=[TEAL]), 320), width="stretch")
    st.subheader("Active thresholds")
    keys = ["window_seconds", "portscan_ports", "slow_portscan_ports", "sweep_hosts", "conn_rate", "volume_pps"]
    table(pd.DataFrame({"setting": keys, "value": [s.get(k) for k in keys]}))
    st.subheader("Detection history")
    table(df_of(d, ["timestamp", "src_ip", "detector", "category", "score", "window_start", "window_end"]), 360)


def p_agents():
    cols = st.columns(5)
    label = {"monitoring": "Network Monitoring", "threat_detection": "Threat Detection", "investigation": "AI Investigation",
             "email_alert": "Email Alert", "response": "Automated Response"}
    skip = {"running", "error", "protocols", "queue"}
    for col, (k, a) in zip(cols, agents.items()):
        colr = "#4fb286" if a.get("running") else "#f85149"
        stats = "<br>".join(f"{n.replace('_', ' ')}: <b>{v}</b>" for n, v in a.items() if n not in skip and isinstance(v, (int, float, str, bool)) and v is not None)[:600]
        col.markdown(f'<div class="ns-card"><div><span class="ns-dot" style="background:{colr}"></span><b>{label[k]}</b></div>'
                     f'<div class="s" style="color:{MUTED};font-size:.78rem;margin-top:6px">{stats}</div></div>', unsafe_allow_html=True)
    st.subheader("Agent activity feed")
    sel = st.selectbox("Agent", ["all"] + list(agents.keys()))
    acts = get("/api/activities", [], limit=300, agent=None if sel == "all" else sel)
    d = df_of(acts, ["timestamp", "agent", "action", "level", "incident_id"])
    if not d.empty:
        d["details"] = [json.dumps(a["details"], default=str)[:220] for a in acts]
    table(d, 420)
    st.subheader("Investigation reasoning")
    reasoning = [a for a in acts if a["action"].startswith("incident_") and a["details"].get("reasoning")]
    if not reasoning:
        st.caption("Reasoning steps appear here once the Investigation Agent opens or updates an incident.")
    for a in reasoning[:5]:
        det = a["details"]
        with st.expander(f"{ts(a['timestamp'])}  {a['action']}  {a.get('incident_id', '')}  ({det.get('severity')})"):
            st.write("Correlated detectors:", ", ".join(det.get("correlated_detectors", [])))
            st.write("Why it was flagged:")
            for r in det["reasoning"]:
                st.write("- " + r)
            st.write(f"Evidence items: {det.get('evidence_items')}, linked packets: {det.get('linked_events')}, score {det.get('score')}")


def p_incidents():
    f1, f2 = st.columns(2)
    sev = f1.selectbox("Severity", ["All"] + SEVS)
    stt = f2.selectbox("Status", ["All", "Open", "Investigating", "Resolved", "FalsePositive"])
    incs = get("/api/incidents", [], limit=500, severity=None if sev == "All" else sev, status=None if stt == "All" else stt)
    table(df_of(incs, ["created_at", "incident_id", "src_ip", "dst_ip", "category", "severity", "threat_score", "status"]), 260)
    if not incs:
        return
    iid = st.selectbox("Open incident", [i["incident_id"] for i in incs])
    d = get(f"/api/incidents/{iid}")
    if not d:
        return
    st.markdown(f"### {d['category']} {badge(d['severity'])}", unsafe_allow_html=True)
    st.caption(f"{d['incident_id']}  |  {d['src_ip']} -> {d.get('dst_ip') or 'multiple'}  |  score {d['threat_score']:.2f}  |  "
               f"created {ts(d['created_at'])}  |  status {d['status']}")
    st.info(d.get("summary") or "")
    a, b = st.columns(2)
    with a:
        st.markdown("**Confirmed evidence** (observed in packet headers)")
        for x in d["confirmed_evidence"]:
            st.markdown("- " + x)
    with b:
        st.markdown("**Suspected / inferred** (not proven)")
        for x in d["suspected_indicators"]:
            st.markdown("- " + x)
    st.success("**Recommended action:** " + (d.get("recommendation") or ""))
    new = st.columns(4)
    for col, s_ in zip(new, ["Investigating", "Resolved", "FalsePositive", "Open"]):
        if col.button(f"Mark {s_}", key=f"st_{s_}_{iid}"):
            ok, res = send("POST", f"/api/incidents/{iid}/status", {"status": s_})
            st.toast("Updated" if ok else str(res))
            st.rerun()
    t1, t2, t3 = st.tabs(["Linked packets", "E-mail notifications", "Response actions"])
    with t1:
        table(df_of(d["events"], ["timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "tcp_flags", "length"]), 300)
    with t2:
        table(df_of(d["notifications"], ["created_at", "sent_at", "recipient", "status", "latency_ms", "error"]))
    with t3:
        table(df_of(d["actions"], ["created_at", "action_type", "target_ip", "status", "approved_by", "result"]))


def p_email():
    s = get("/api/settings") or {}
    st_ = get("/api/emails/stats") or {"counts": {}, "latency": {}}
    c = st.columns(4)
    cnt, lat = st_["counts"], st_["latency"]
    kpi(c[0], "SMTP", "configured" if s.get("smtp_configured") else "NOT configured", s.get("smtp_host", ""), TEAL if s.get("smtp_configured") else SEV_COLOR["Critical"])
    kpi(c[1], "Sent", cnt.get("Sent", 0))
    kpi(c[2], "Failed", cnt.get("Failed", 0), "", SEV_COLOR["Critical"] if cnt.get("Failed") else TEXT)
    kpi(c[3], "Suppressed (duplicates)", cnt.get("Suppressed", 0))
    st.subheader("Delivery latency (measured)")
    if lat.get("samples"):
        m = st.columns(5)
        for col, (k, lab) in zip(m, [("avg_ms", "average"), ("p50_ms", "median"), ("p95_ms", "95th pct"), ("min_ms", "fastest"), ("max_ms", "slowest")]):
            kpi(col, lab, f"{lat[k]:.0f} ms", f"n = {lat['samples']}")
        st.caption("Latency = incident triggers the alert -> SMTP server accepts the message. Inbox delivery afterwards is outside NetSentinel's control.")
    else:
        st.info("No alert e-mail has been sent yet, so there is nothing to measure.")
    to = s.get("admin_email") or "(not set)"
    if st.button(f"Send test e-mail to {to}", disabled=not s.get("smtp_configured")):
        ok, res = send("POST", "/api/emails/test", {"actor": "dashboard"})
        if ok and res.get("ok"):
            st.success(f"Delivered to SMTP server in {res['latency_ms']:.0f} ms")
        else:
            st.error(res.get("error") if ok else res)
    st.caption(f"Alerts are sent for severity >= {s.get('alert_min_severity')} with a {s.get('alert_cooldown_seconds')} s duplicate cool-down. "
               f"Credentials are read from environment variables only.")
    st.subheader("Notification history")
    table(df_of(get("/api/emails", [], limit=300), ["created_at", "sent_at", "incident_id", "severity", "recipient", "status", "latency_ms", "error"]), 400)


def p_response():
    r = get("/api/responses") or {"actions": [], "active_blocks": [], "blocking_enabled": False}
    if r["blocking_enabled"]:
        st.warning("IP blocking is ENABLED. Each block still needs your explicit approval below.")
    else:
        st.info("IP blocking is disabled (dry-run). Approving records the decision but changes no firewall rule. Enable it in System Settings.")
    st.subheader("Pending approval")
    pend = [a for a in r["actions"] if a["status"] == "PendingApproval"]
    if not pend:
        st.caption("Nothing waiting for a decision.")
    for a in pend:
        c = st.columns([3, 2, 1, 1])
        c[0].markdown(f"**Block `{a['target_ip']}`**  \n<span style='color:{MUTED}'>{a['incident_id']}  |  {a['result'] or ''}</span>", unsafe_allow_html=True)
        c[1].caption(ts(a["created_at"]))
        if c[2].button("Approve", key=f"ap_{a['action_id']}", type="primary"):
            ok, res = send("POST", f"/api/responses/{a['action_id']}/approve", {"actor": "dashboard"})
            (st.success if ok else st.error)(res.get("message", "done") if ok else res)
            time.sleep(1.2)
            st.rerun()
        if c[3].button("Reject", key=f"rj_{a['action_id']}"):
            send("POST", f"/api/responses/{a['action_id']}/reject", {"actor": "dashboard", "reason": "rejected in dashboard"})
            st.rerun()
    st.subheader("Active blocks")
    if not r["active_blocks"]:
        st.caption("No active NetSentinel firewall rules.")
    for a in r["active_blocks"]:
        c = st.columns([3, 2, 1])
        c[0].markdown(f"`{a['target_ip']}`  \n<span style='color:{MUTED}'>since {ts(a['executed_at'])}</span>", unsafe_allow_html=True)
        if c[2].button("Unblock", key=f"ub_{a['action_id']}"):
            ok, res = send("POST", "/api/responses/unblock", {"ip": a["target_ip"], "actor": "dashboard"})
            (st.success if ok else st.error)(res.get("message", "done") if ok else res)
            time.sleep(1.2)
            st.rerun()
    st.subheader("Response history")
    table(df_of(r["actions"], ["created_at", "incident_id", "action_type", "target_ip", "status", "approved_by", "result"]), 300)
    st.subheader("Audit log")
    aud = get("/api/audit", [], limit=200)
    d = df_of(aud, ["timestamp", "actor", "action", "target"])
    if not d.empty:
        d["details"] = [json.dumps(a["details"], default=str)[:200] for a in aud]
    table(d, 300)


def p_analytics():
    a, b = st.columns(2)
    with a:
        st.subheader("Protocols over time")
        d = df_of(get("/api/protocol-series", [], minutes=minutes, bucket_s=30 if minutes <= 60 else 120, anchor=anchor))
        if d.empty:
            st.info("No traffic in this window.")
        else:
            st.plotly_chart(style(px.area(d, x="time", y="packets", color="protocol"), 320),width="stretch")
    with b:
        st.subheader("Packet size distribution")
        d = df_of(get("/api/packet-sizes", [], minutes=minutes, anchor=anchor))
        if not d.empty:
            st.plotly_chart(style(px.bar(d, x="bin", y="packets", color_discrete_sequence=[TEAL]), 320), width="stretch")
    a, b = st.columns(2)
    with a:
        st.subheader("Top talkers")
        d = df_of(get("/api/top-talkers", [], minutes=minutes, anchor=anchor))
        if not d.empty:
            st.plotly_chart(style(px.bar(d, x="packets", y="src_ip", orientation="h", color_discrete_sequence=[TEAL]), 340),width="stretch")
            table(d)
    with b:
        st.subheader("Top destination ports")
        d = df_of(get("/api/top-ports", [], minutes=minutes, anchor=anchor))
        if not d.empty:
            d["port"] = d["dst_port"].astype(str) + "/" + d["protocol"]
            st.plotly_chart(style(px.bar(d, x="packets", y="port", orientation="h", color_discrete_sequence=["#e3b341"]), 340), width="stretch")


def p_reports():
    m = get("/api/metrics") or {}
    st.subheader("Measured detection quality")
    ev = m.get("evaluation")
    if not ev:
        st.info("No evaluation has been saved yet. Nothing is shown rather than inventing numbers.  \n"
                "Run `python -m netsentinel.tools.evaluate synthetic --save` or, with your own labelled lab capture, "
                "`python -m netsentinel.tools.evaluate db --attackers <IP> --save`.")
    else:
        st.warning(ev["note"])
        rows = []
        for k, lab in (("rules_only", "Rules only"), ("isolation_forest_only", "Isolation Forest only"), ("rules_plus_ml", "Rules + ML")):
            if k in ev:
                x = ev[k]
                rows.append({"detector": lab, "precision": x["precision"], "recall": x["recall"], "F1": x["f1"],
                             "false-positive rate": x["fpr"], "TP": x["tp"], "FP": x["fp"], "FN": x["fn"], "TN": x["tn"]})
        table(pd.DataFrame(rows))
        if ev.get("detection_delay_s"):
            st.caption(f"Detection delay (event time): median {ev['detection_delay_s']['median']} s over {ev['detection_delay_s']['n']} detected attacks.  "
                       f"Generated {ev.get('generated_at')}.")
        if ev.get("missed"):
            st.caption("Missed attacks: " + ", ".join(ev["missed"]))
    st.subheader("E-mail delivery latency")
    lat = (m.get("email") or {}).get("latency", {})
    st.write(lat if lat.get("samples") else "No alert e-mails sent yet.")
    st.subheader("Export")
    tbl = st.selectbox("Table", ["incidents", "email_notifications", "response_actions", "audit_log", "threat_scores", "agent_activities", "network_events"])
    if st.button("Prepare CSV"):
        try:
            r = requests.get(f"{API}/api/export/{tbl}", headers=_headers(), timeout=60)
            r.raise_for_status()
            st.session_state["csv"] = (tbl, r.text)
        except Exception as ex:
            st.error(str(ex))
    if st.session_state.get("csv", (None,))[0] == tbl:
        st.download_button(f"Download {tbl}.csv", st.session_state["csv"][1], file_name=f"{tbl}.csv", mime="text/csv")
    st.subheader("Application log (tail)")
    lines = (get("/api/logs", {"lines": []}, lines=200) or {}).get("lines", [])
    st.code("\n".join(lines[-120:]) or "log file is empty", language="text")


def p_fim():
    s = get("/api/settings") or {}
    f = agents.get("file_integrity", {})
    is_admin = st.session_state.get("role") == "admin"
    c = st.columns(5)
    kpi(c[0], "File watcher", "running" if f.get("running") else "stopped", "", TEAL if f.get("running") else SEV_COLOR["Critical"])
    kpi(c[1], "Files watched", f"{f.get('files_watched', 0):,}", f"{len(f.get('paths', []))} path(s)")
    kpi(c[2], "Scans", f"{f.get('scans', 0):,}", f"last: {ts(f.get('last_scan')) or 'never'}")
    kpi(c[3], "Changes detected", f"{f.get('changes', 0):,}", "since start")
    kpi(c[4], "Change e-mails", f.get("emails_sent", 0), f"{f.get('emails_failed', 0)} failed",
        SEV_COLOR["Critical"] if f.get("emails_failed") else TEXT)
    if not s.get("smtp_configured"):
        st.warning("E-mail is NOT configured (NS_SMTP_USER / NS_SMTP_PASSWORD / NS_ADMIN_EMAIL in .env): changes are recorded here but no mail is sent.")
    if f.get("last_error"):
        st.caption(f"Last warning: {f['last_error']}")
    st.caption("Detects created, modified (content hash changed), deleted, renamed/moved files and permission changes in the watched "
               "folders and all sub-folders. The first scan of a new path only records a baseline. NetSentinel cannot tell which user "
               "or program made a change.")
    st.subheader("Watched paths")
    with st.form("fim_settings"):
        paths = st.text_area("One folder or file per line", "\n".join(s.get("fim_paths", [])), height=110,
                             disabled=not is_admin)
        a, b = st.columns(2)
        sev = a.selectbox("Minimum severity to e-mail", SEVS[::-1],
                          index=SEVS[::-1].index(s.get("fim_alert_min_severity", "Low")), disabled=not is_admin)
        every_s = b.number_input("Scan every (s)", 2, 3600, int(s.get("fim_interval_seconds", 10)), disabled=not is_admin)
        if st.form_submit_button("Save watch list", type="primary", disabled=not is_admin):
            lines = [x.strip() for x in paths.splitlines() if x.strip()]
            ok, res = send("PUT", "/api/settings", {"changes": {"fim_paths": lines, "fim_alert_min_severity": sev,
                                                                  "fim_interval_seconds": int(every_s)}})
            st.success("Saved. New paths are baselined on the next scan.") if ok else st.error(str(res))
    if not is_admin:
        st.caption("Only administrators can change the watch list.")
    if st.button("Scan now", disabled=not (is_admin and s.get("fim_paths"))):
        ok, res = send("POST", "/api/fim/scan")
        st.success(f"Scan finished: {res.get('changes', 0)} change(s).") if ok else st.error(str(res))
    st.subheader("Detected changes")
    d = df_of(get("/api/fim/events", [], limit=500),
              ["timestamp", "severity", "change_type", "path", "old_path", "old_size", "new_size", "email_status"])
    table(d, 420)
    if not d.empty:
        st.download_button("Download CSV", d.to_csv(index=False), "file_integrity_events.csv", "text/csv")




def p_sysmon():
    st.subheader("Sysmon Process & Network Telemetry")
    st.caption("Read-only Windows Sysmon event collection.")

    # Computer Security Advisor
    st.subheader("Computer Security Posture")

    if st.button("Recheck Security Score"):
        st.rerun()

    posture = get("/api/security-posture", {})

    if posture.get("available"):
        score = int(posture.get("score", 0))
        passed = posture.get("passed", 0)
        total = posture.get("total", 0)

        st.metric("Computer Security Score", f"{score}/100")
        st.progress(max(0, min(score, 100)) / 100)
        st.caption(f"{passed} checks passed out of {total} verified checks.")

        if score >= 80:
            st.success("Good security posture")
        elif score >= 50:
            st.warning("Security improvements recommended")
        else:
            st.error("Your computer needs security improvements")

        st.markdown("#### Security Findings")

        for check in posture.get("checks", []):
            name = check.get("name", "Security Check")
            status = check.get("status", "Unknown")

            with st.expander(f"{status} — {name}", expanded=(status == "Review")):
                if status == "Pass":
                    st.success(check.get("detail", "Check passed."))

                elif status == "Review":
                    st.error(check.get("detail", "Configuration needs review."))
                    st.write("**Risk:**", check.get("risk", "Unknown"))
                    st.write("**Why is the score affected?**")
                    st.write(check.get("impact", "Not available"))

                    st.write("**Recommended improvement:**")
                    st.write(check.get("recommendation", "Not available"))

                    steps = check.get("how_to_fix", [])
                    if steps:
                        st.write("**How to fix:**")
                        for i, step in enumerate(steps, 1):
                            st.write(f"{i}. {step}")

                else:
                    st.warning(check.get("detail", "Could not verify this check."))
                    st.caption("Unknown checks are excluded from the score.")

        st.caption(posture.get("note", ""))

    else:
        st.warning("Security posture assessment is unavailable.")

    c1, c2 = st.columns([1, 3])

    if c1.button("Collect latest Sysmon events", type="primary"):
        with st.spinner("Reading Windows event log..."):
            ok, res = send("POST", "/api/sysmon/refresh")
            if ok:
                st.session_state["sysmon_result"] = res
            else:
                st.error(str(res))

    result = st.session_state.get("sysmon_result") or get(
        "/api/sysmon/events",
        {"available": False, "events": [], "error": "No data"}
    )
    # st.write("DEBUG RESULT:", result)

    if not result.get("available"):
        st.warning(result.get("error") or "Sysmon is not available.")
        return

    events = result.get("events", [])

    if not isinstance(events, list):
        st.error(f"Invalid Sysmon events data: {type(events).__name__}")
        return

    st.metric("Events retrieved", len(events))

    if not events:
        st.info("No Sysmon events available for triage.")
        return

    def triage_event(e):
        eid = int(e.get("event_id") or 0)
        cmd = str(e.get("command_line") or "").lower()
        filepath = str(e.get("target_filename") or "").lower()
        port = str(e.get("destination_port") or "")

        severity = "Low"
        reasons = []

        if eid == 1:
            if any(x in cmd for x in (
                "-enc", "-encodedcommand",
                "downloadstring", "invoke-expression",
                "frombase64string"
            )):
                severity = "High"
                reasons.append("Encoded or dynamic command execution indicator")

        elif eid == 11:
            if any(x in filepath for x in (
                "\\temp\\", "\\downloads\\",
                "\\startup\\", "\\appdata\\"
            )):
                severity = "Medium"
                reasons.append("File created in a commonly abused location")

            if filepath.endswith((
                ".exe", ".dll", ".ps1", ".vbs",
                ".js", ".bat", ".cmd"
            )):
                if severity == "Low":
                    severity = "Medium"
                reasons.append("Executable or script file created")

        elif eid == 3:
            if port in ("4444", "1337", "31337", "5555"):
                severity = "Medium"
                reasons.append("Connection uses a port worth investigating")

        elif eid == 7:
            if any(x in filepath for x in ("\\temp\\", "\\downloads\\")):
                severity = "Medium"
                reasons.append("Module loaded from a temporary or download location")

        elif eid == 22:
            if not e.get("query_name"):
                reasons.append("DNS query name is unavailable")


        if not reasons:
            reasons.append("No configured high-risk indicator detected")

        return severity, reasons

    rows = []

    for e in events:
        severity, reasons = triage_event(e)

        rows.append({
            "Time (UTC)": e.get("timestamp"),
            "Event ID": e.get("event_id"),
            "Severity": severity,
            "Reason": "; ".join(reasons),
            "Process": e.get("process"),
            "PID": e.get("pid"),
            "Source IP": e.get("source_ip"),
            "Destination IP": e.get("destination_ip"),
            "Destination Port": e.get("destination_port"),
            "DNS Query": e.get("query_name"),
            "File": e.get("target_filename")
        })

    d = pd.DataFrame(rows)

    st.subheader("Sysmon Event Records")
    st.dataframe(d, use_container_width=True, height=360, hide_index=True)

    st.download_button(
        "Download Sysmon CSV",
        d.to_csv(index=False),
        "sysmon_events.csv",
        "text/csv"
    )

    st.markdown("#### Event Triage & Investigation")

    counts = d["Severity"].value_counts()

    a, b, c = st.columns(3)
    a.metric("High", int(counts.get("High", 0)))
    b.metric("Medium", int(counts.get("Medium", 0)))
    c.metric("Low", int(counts.get("Low", 0)))

    choices = [
        f"{i+1}. [{rows[i]['Severity']}] Event {e.get('event_id')} - "
        f"{e.get('process') or e.get('target_filename') or 'System event'}"
        for i, e in enumerate(events)
    ]

    selected = st.selectbox(
        "Select event to investigate",
        range(len(events)),
        format_func=lambda i: choices[i]
    )

    ev = events[selected]
    severity, reasons = triage_event(ev)

    st.markdown("##### Investigation result")
    st.write("**Severity:**", severity)

    for reason in reasons:
        st.write("- ", reason)

    st.write("**Process:**", ev.get("process"))
    st.write("**Process ID:**", ev.get("pid"))
    st.write("**File path:**", ev.get("target_filename"))
    st.write("**Command line:**", ev.get("command_line"))
    st.write("**Destination IP:**", ev.get("destination_ip"))
    st.write("**Destination port:**", ev.get("destination_port"))
    st.write("**DNS query:**", ev.get("query_name"))

    with st.expander("View complete raw event evidence"):
        st.json(ev)

    st.caption(
        "Rule-based heuristic triage only. Severity indicates investigation "
        "priority, not a confirmed malware verdict. No files are executed "
        "or modified."
    )



def p_settings():
    s = get("/api/settings") or {}
    c = st.columns(4)
    kpi(c[0], "Capture interface", s.get("capture_iface", ""), s.get("bpf_filter", ""))
    kpi(c[1], "SMTP user", s.get("smtp_user") or "not set", "password is never displayed")
    kpi(c[2], "Admin e-mail", s.get("admin_email") or "not set")
    kpi(c[3], "Protected IPs", len(s.get("protected_ips", [])), ", ".join(s.get("protected_ips", []))[:60])
    st.caption("Capture interface, SMTP credentials, protected IPs and API token come from the .env file and need a restart to change.")
    with st.form("settings"):
        st.subheader("Alerting")
        a, b, c3 = st.columns(3)
        sev = a.selectbox("Minimum severity to e-mail", SEVS[::-1], index=SEVS[::-1].index(s.get("alert_min_severity", "High")))
        cool = b.number_input("Duplicate cool-down (s)", 5, 86400, int(s.get("alert_cooldown_seconds", 300)))
        mail = c3.text_input("Administrator e-mail", s.get("admin_email", ""))
        st.subheader("Detection thresholds")
        d = st.columns(4)
        win = d[0].number_input("Window (s)", 2, 120, int(s.get("window_seconds", 10)))
        ps = d[1].number_input("Port-scan ports / window", 2, 10000, int(s.get("portscan_ports", 15)))
        sps = d[2].number_input("Slow-scan ports / long window", 5, 10000, int(s.get("slow_portscan_ports", 40)))
        sw = d[3].number_input("Sweep hosts / window", 2, 10000, int(s.get("sweep_hosts", 20)))
        e = st.columns(3)
        cr = e[0].number_input("SYNs to one host:port / window", 2, 100000, int(s.get("conn_rate", 30)))
        vp = e[1].number_input("Non-established packets/s", 10, 1000000, int(s.get("volume_pps", 500)))
        dc = e[2].number_input("Detection cool-down (s)", 5, 3600, int(s.get("detection_cooldown_seconds", 60)))
        st.subheader("Response")
        blk = st.toggle("Enable real IP blocking (still requires per-action approval)", value=bool(s.get("blocking_enabled")))
        st.caption("Blocking needs Administrator rights and only affects Windows Firewall rules named NetSentinel-Block-<ip>.")
        if st.form_submit_button("Save settings", type="primary"):
            ok, res = send("PUT", "/api/settings", {"actor": "dashboard", "changes": {
                "alert_min_severity": sev, "alert_cooldown_seconds": int(cool), "admin_email": mail, "window_seconds": int(win),
                "portscan_ports": int(ps), "slow_portscan_ports": int(sps), "sweep_hosts": int(sw), "conn_rate": int(cr),
                "volume_pps": int(vp), "detection_cooldown_seconds": int(dc), "blocking_enabled": bool(blk)}})
            if ok:
                 st.success("Saved and applied immediately.")
            else:
                 st.error(str(res))

pages = {
    "Security Overview": p_overview,
    "Live Network Monitoring": p_live,
    "Threat Detection": p_threats,
    "AI Agent Activity": p_agents,
    "Security Incidents": p_incidents,
    "Email Notifications": p_email,
    "Response Management": p_response,
    "File Integrity": p_fim,
    "Network Analytics": p_analytics,
    "Sysmon & Endpoint": p_sysmon,
    "Reports and Logs": p_reports,
    "Security Settings": lambda: mfa_ui.security_page(_Ctx),
    "System Settings": p_settings,
}

_ = pages[page]()

if auto:
    time.sleep(every)
    st.rerun()
