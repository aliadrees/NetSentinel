"""Executes every dashboard page against real stored data with Streamlit/Plotly mocked out.
It catches KeyErrors, pandas misuse and API-contract mistakes. It does NOT check visual rendering."""
import random
import runpy
import sys
from pathlib import Path
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlparse

from netsentinel import services, simulate as sim
from netsentinel.orchestrator import Orchestrator

class _Stop(Exception):
    pass


T0 = 1_800_000_000.0
PAGES = ["Security Overview", "Live Network Monitoring", "Threat Detection", "AI Agent Activity",
         "Security Incidents", "Email Notifications", "Response Management", "File Integrity",
         "Network Analytics", "Reports and Logs", "System Settings"]


def populated(mail_settings, sent):
    mail_settings.blocking_enabled = False
    o = Orchestrator(mail_settings, capture=False, sender=sent.append, synchronous=True)
    o.responder._own_ips = {"192.168.1.20"}
    rng = random.Random(1)
    ev = sorted(sim.benign_browsing(rng, T0, "192.168.1.100", 60).events +
                sim.syn_scan(rng, T0 + 20, "93.184.216.34", "192.168.1.20", 400, 300).events, key=lambda e: e.timestamp)
    for i in range(0, len(ev), 200):
        o.ingest(ev[i:i + 200])
    return o


def fake_api(o):
    db = o.db

    def route(path, q):
        a = q.get("anchor")
        m = int(q.get("minutes", 15))
        table = {
            "/api/status": lambda: o.status(),
            "/api/overview": lambda: services.overview(db, m, a),
            "/api/traffic": lambda: services.traffic_series(db, m, int(q.get("bucket_s", 10)), a),
            "/api/protocol-series": lambda: services.protocol_series(db, m, int(q.get("bucket_s", 30)), a),
            "/api/protocols": lambda: services.protocols(db, m, a),
            "/api/top-talkers": lambda: services.top_talkers(db, m, 10, a),
            "/api/top-ports": lambda: services.top_ports(db, m, 10, a),
            "/api/packet-sizes": lambda: services.packet_sizes(db, m, a),
            "/api/events": lambda: db.recent_events(int(q.get("limit", 100))),
            "/api/suspicious-ips": lambda: services.suspicious_ips(db),
            "/api/detections": lambda: db.recent_scores(int(q.get("limit", 200))),
            "/api/activities": lambda: db.recent_activities(int(q.get("limit", 200)), q.get("agent")),
            "/api/incidents": lambda: db.list_incidents(int(q.get("limit", 200)), q.get("status"), q.get("severity")),
            "/api/emails": lambda: db.list_notifications(),
            "/api/emails/stats": lambda: services.email_stats(db),
            "/api/responses": lambda: {"actions": db.list_actions(), "active_blocks": o.responder.active_blocks(),
                                       "blocking_enabled": o.responder.blocking_enabled()},
            "/api/audit": lambda: db.recent_audit(),
            "/api/settings": lambda: o.settings_view(),
            "/api/metrics": lambda: {"evaluation": db.get_setting("evaluation_results"), "email": services.email_stats(db)},
            "/api/logs": lambda: {"lines": ["log line"]},
            "/api/fim/events": lambda: o.fim.recent(),
        }
        if path.startswith("/api/incidents/"):
            return services.incident_detail(db, path.rsplit("/", 1)[1])
        return table[path]()

    def get(url, params=None, headers=None, timeout=None):
        u = urlparse(url)
        q = {k: str(v) for k, v in (params or {}).items()}
        r = MagicMock()
        r.json.return_value = route(u.path, q)
        r.raise_for_status.return_value = None
        r.status_code = 200
        return r
    return get


def run_page(page, o, logged_in=True):
    sys.path.insert(0, str(Path('dashboard').resolve()))
    saved = {k: sys.modules.get(k) for k in ("streamlit", "streamlit.components", "streamlit.components.v1", "plotly", "plotly.express", "plotly.graph_objects", "requests")}
    st = MagicMock()
    st.session_state = ({"token": "test-session", "username": "tester", "role": "admin", "must_change": False}
                        if logged_in else {})
    def col():
        c = MagicMock()
        c.button.return_value = False          # nobody clicks anything in a smoke run
        return c
    st.columns.side_effect = lambda spec, **k: [col() for _ in range(spec if isinstance(spec, int) else len(spec))]
    st.tabs.side_effect = lambda labels: [col() for _ in labels]
    st.selectbox.side_effect = lambda label, options, **k: options[0]
    st.sidebar.radio.return_value = page
    st.sidebar.select_slider.return_value = 720
    st.sidebar.checkbox.return_value = True            # anchor to newest event (data is timestamped in 2027)
    st.sidebar.toggle.return_value = False
    st.sidebar.slider.return_value = 5
    st.slider.return_value = 50
    st.button.return_value = False
    st.number_input.side_effect = lambda label, *a, **k: a[-1] if a else 0
    st.text_input.side_effect = lambda label, value="", **k: value
    st.toggle.return_value = False
    st.form_submit_button.return_value = False
    st.download_button.return_value = False
    st.stop.side_effect = _Stop                         # like Streamlit: nothing after st.stop() runs
    req = MagicMock()
    req.get = fake_api(o)
    sys.modules.update({"streamlit": st, "streamlit.components": MagicMock(), "streamlit.components.v1": MagicMock(), "plotly": MagicMock(), "plotly.express": MagicMock(),
                        "plotly.graph_objects": MagicMock(), "requests": req})
    try:
        runpy.run_path("dashboard/app.py", run_name="__main__")
    except _Stop:
        pass
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    return st


def test_every_dashboard_page_runs_on_real_data(mail_settings, sent):
    o = populated(mail_settings, sent)
    assert o.db.list_incidents(), "fixture must contain an incident"
    for page in PAGES:
        st = run_page(page, o)
        assert not st.error.called or page == "Security Overview" and not o.status()["agents"]["monitoring"]["running"], page
        assert st.markdown.called or st.subheader.called or st.dataframe.called, page


def test_overview_shows_real_incident_and_capture_state(mail_settings, sent):
    o = populated(mail_settings, sent)
    st = run_page("Security Overview", o)
    html = " ".join(str(c.args[0]) for c in st.markdown.call_args_list if c.args)
    assert "Active critical incident" in html or "High-severity activity" in html      # derived from stored incidents
    assert "Capture is NOT running" in html                                           # no monitor was started: told honestly


def test_every_endpoint_used_by_dashboard_exists_in_api():
    """The real FastAPI app cannot be imported without FastAPI installed, so compare the route table statically."""
    import re
    api = open("netsentinel/api.py", encoding="utf-8").read()
    routes = {(m.group(1).upper(), re.sub(r"\{[^}]+\}", "{}", m.group(2)))
              for m in re.finditer(r'@app\.(get|post|put)\(\s*"([^"]+)"', api)}
    dash = open("dashboard/app.py", encoding="utf-8").read()
    used = {("GET", re.sub(r"\{[^}]+\}", "{}", p)) for p in re.findall(r'get\(f?"(/api/[^"?]+)"', dash)}
    used |= {(m.upper(), re.sub(r"\{[^}]+\}", "{}", p)) for m, p in re.findall(r'send\("(\w+)", f?"(/api/[^"]+)"', dash)}
    used |= {("GET", "/api/export/{}")}
    missing = used - routes
    assert not missing, missing


def test_dashboard_shows_login_page_without_session(mail_settings, sent):
    o = populated(mail_settings, sent)
    st = run_page("Security Overview", o, logged_in=False)
    assert st.form_submit_button.called and not st.sidebar.radio.called    # nothing but the login form is rendered
    assert st.stop.called
