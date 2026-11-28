"""Runs the USB + face UI code against canned API data with Streamlit mocked. Checks logic/NameErrors only, NOT visuals."""
import importlib
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock


def _st():
    st = MagicMock()
    st.session_state = {}
    st.tabs.side_effect = lambda labels: [MagicMock() for _ in labels]
    def widget():
        w = MagicMock()
        for name in ("button", "form_submit_button", "checkbox", "toggle"):
            getattr(w, name).return_value = False
        w.number_input.return_value = 5
        return w
    st.columns.side_effect = lambda n: [widget() for _ in (range(n) if isinstance(n, int) else n)]
    for name in ("button", "form_submit_button", "checkbox", "toggle"):
        getattr(st, name).return_value = False
    st.text_input.return_value = ""
    st.slider.return_value = 0.36
    st.number_input.return_value = 5
    st.rerun.side_effect = RuntimeError("rerun")
    return st


def _load(st):
    sys.modules["streamlit"] = st
    sys.path.insert(0, str(Path(__file__).parents[1] / "dashboard"))
    sys.modules.pop("mfa_ui", None)
    return importlib.import_module("mfa_ui")


def _ctx(routes):
    def get(path, default=None, **kw):
        return routes.get(path, default)

    def send(method, path, body=None):
        return routes.get(method + " " + path, (True, {}))
    return SimpleNamespace(get=get, send=send, get_bytes=lambda p: b"jpeg", df_of=lambda *a, **k: [], table=lambda *a, **k: None,
                           kpi=lambda *a, **k: None)


def test_login_panel_states():
    st = _st()
    ui = _load(st)
    assert ui.login_panel(_ctx({"/api/mfa/login/overview": {"enabled": False}})) is False     # hidden when disabled
    drive = {"path": "E:\\", "label": "KEY", "status": "registered", "device_name": "Office"}
    ov = {"enabled": True, "drives": [drive]}
    # no ticket yet + registered stick -> begin is called (automatic detection) and the page reruns
    try:
        ui.login_panel(_ctx({"/api/mfa/login/overview": ov, "POST /api/mfa/login/begin": (True, {"ticket": "T"})}))
        raise AssertionError("expected rerun")
    except RuntimeError as ex:
        assert str(ex) == "rerun" and st.session_state["mfa_ticket"] == "T"
    base = {"device_name": "Office", "drive": "KEY", "reason": None, "progress": {"matched": 2, "frames": 3}, "prompt": "Look"}
    for state, polling in (("usb_pin", False), ("face_scan", True), ("failed", False)):
        reason = "face_mismatch" if state == "failed" else None
        r = ui.login_panel(_ctx({"/api/mfa/login/overview": ov, "POST /api/mfa/login/T": (True, {}),
                                 "GET /api/mfa/login/T": (True, {**base, "state": state, "reason": reason})}))
        assert r is polling, state
    # a refused drive is remembered, so the API is not hit again on every poll
    st2 = _st(); ui2 = _load(st2); calls = []
    ctx = _ctx({"/api/mfa/login/overview": ov})
    ctx.send = lambda m, p, b=None: (calls.append(p) or (False, "too many failed attempts"))
    ui2.login_panel(ctx); ui2.login_panel(ctx)
    assert calls.count("/api/mfa/login/begin") == 1


def test_security_page_renders_for_admin_only():
    st = _st()
    ui = _load(st)
    st.session_state["role"] = "analyst"
    ui.security_page(_ctx({}))
    st.warning.assert_called()
    st.session_state["role"] = "admin"
    status = {"usb_active": 1, "usb_total": 2, "face_enrolled": True, "recovery_codes_left": 8, "face": {"enrolled": True, "models_ready": True},
              "config": {"enabled": True, "liveness_required": True, "face_threshold": 0.36, "max_failures": 5, "lockout_seconds": 300},
              "system": {"platform": "windows", "face_models_ready": True, "usb_monitor_error": None}}
    ui.security_page(_ctx({"/api/mfa/status": status, "/api/mfa/usb/drives": [{"path": "E:\\", "label": "K", "status": "no_key"}],
                           "/api/mfa/usb/devices": [{"device_id": "USB-1", "name": "k", "status": "active"}],
                           "/api/mfa/face/enroll/status": {"state": "idle"}}))
