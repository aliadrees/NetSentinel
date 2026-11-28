"""USB + face authentication UI (Streamlit): the login panel and the 'Security Settings' page.
Everything is read from / sent to the NetSentinel API (/api/mfa/*); no secrets are kept in the browser session
except the one-time recovery codes shown right after they are generated."""
from __future__ import annotations

import time

import streamlit as st

CSS = """
<style>
.mfa-steps{display:flex;gap:8px;margin:6px 0 14px 0;flex-wrap:wrap}
.mfa-step{flex:1;min-width:120px;border:1px solid #1b2a44;border-radius:6px;padding:8px 10px;background:#0e1626;font-size:.82rem;color:#7f90a8}
.mfa-step b{display:block;color:#dbe5f3;font-size:.9rem}
.mfa-step.on{border-color:#36d1c4;color:#36d1c4}
.mfa-step.ok{border-color:#4fb286;color:#4fb286}
.mfa-step.bad{border-color:#f85149;color:#f85149}
.mfa-scan{height:4px;border-radius:2px;background:linear-gradient(90deg,transparent,#36d1c4,transparent);background-size:200% 100%;animation:mfascan 1.2s linear infinite;margin:6px 0 10px 0}
@keyframes mfascan{0%{background-position:200% 0}100%{background-position:-200% 0}}
.mfa-banner{border-radius:6px;padding:12px 16px;border:1px solid #1b2a44;border-left-width:6px;background:#0e1626;margin:8px 0}
</style>
"""



def _show_dialog(title: str, render) -> None:
    """Render a real Streamlit modal when supported, with a safe inline fallback."""
    dialog_api = getattr(st, "dialog", None) or getattr(st, "experimental_dialog", None)
    if dialog_api is None:
        render()
        return
    try:
        decorator = dialog_api(title, width="small")
    except TypeError:
        decorator = dialog_api(title)
    decorator(render)()


def _biometric_header(method: str, prompt: str, state_label: str = "AUTHENTICATION IN PROGRESS") -> None:
    """Consistent, high-visibility biometric status panel used inside modal dialogs."""
    icon = "👆" if method == "fingerprint" else ("🔐" if method == "usb" else "📷")
    html = f"""<div style=\"text-align:center;padding:12px 8px 8px\">
      <div style=\"font-size:52px;line-height:1.2\">{icon}</div>
      <div style=\"font-size:1.2rem;font-weight:700;margin-top:8px\">{method.title()} Authentication</div>
      <div style=\"font-size:.75rem;letter-spacing:.12em;color:#36d1c4;margin-top:8px\">{state_label}</div>
      <div style=\"font-size:1rem;margin-top:12px\">{prompt}</div>
    </div>"""
    st.markdown(html, unsafe_allow_html=True)
    st.markdown('<div class="mfa-scan"></div>', unsafe_allow_html=True)

def _steps(state: str, stage: str | None, factors: list[str] | None = None) -> str:
    factors = factors or ["usb", "pin", "face"]
    names = ["USB detected", "USB + PIN" if "pin" in factors else "USB key verified"]
    if "fingerprint" in factors:
        names.append("Fingerprint")
    if "face" in factors:
        names.append("Face + liveness")
    names.append("Access granted")
    index = {"usb": 1, "fingerprint": names.index("Fingerprint") if "fingerprint" in factors else 1,
             "face": names.index("Face + liveness") if "face" in factors else 1}
    current = {
        "none": 0, "usb_pin": 1, "usb_verifying": 1,
        "fingerprint_scan": index.get("fingerprint", 1),
        "face_scan": index.get("face", 1), "success": len(names),
        "failed": -1, "cancelled": -1,
    }.get(state, 0)

    def cls(i: int) -> str:
        if current == -1:
            failed_at = index.get(stage or "usb", 1)
            return "bad" if i == failed_at else ("ok" if i < failed_at else "")
        return "ok" if i < current else ("on" if i == current else "")

    return '<div class="mfa-steps">' + "".join(
        f'<div class="mfa-step {cls(i)}"><b>{i + 1}. {name}</b>'
        f'{"done" if cls(i) == "ok" else ("in progress" if cls(i) == "on" else ("failed" if cls(i) == "bad" else "waiting"))}</div>'
        for i, name in enumerate(names)) + "</div>"


def login_panel(ctx) -> bool:
    """Render the USB + face sign-in area. Returns True when something is in progress (page should poll)."""
    ov = ctx.get("/api/mfa/login/overview")
    if not ov or not ov.get("enabled"):
        return False
    st.markdown(CSS, unsafe_allow_html=True)
    st.markdown("##### 🔐 USB + Multi-factor sign-in")
    ss = st.session_state
    tid = ss.get("mfa_ticket")
    drives = ov.get("drives", [])
    if tid is None:
        reg = [d for d in drives if d["status"] == "registered"]
        st.markdown(_steps("none", None, ov.get("required_factors")), unsafe_allow_html=True)
        # remember refused drives so we never hammer the API (every refusal is an audited failure that counts
        # toward the lockout); entries clear when the stick is pulled out or "Retry" is pressed
        blocked = ss.setdefault("mfa_blocked", {})
        for p in [p for p in blocked if p not in {d["path"] for d in drives}]:
            blocked.pop(p)
        for d in reg:
            if d["path"] in blocked:
                st.error(blocked[d["path"]])
                if st.button("Retry", key="mfa_retry"):
                    blocked.pop(d["path"])
                    st.rerun()
                return False
        if reg:
            ok, res = ctx.send("POST", "/api/mfa/login/begin", {"drive": reg[0]["path"]})
            if ok:
                ss["mfa_ticket"] = res["ticket"]
                st.rerun()
            blocked[reg[0]["path"]] = str(res)
            st.error(str(res))
            return False
        for d in drives:
            if d["status"] == "revoked":
                st.error(f"USB '{d['device_name']}' ({d['path']}) has been revoked and cannot be used.")
            elif d["status"] == "unregistered":
                st.warning(f"USB {d['path']} is not registered with NetSentinel.")
        if not drives:
            st.info("Insert your registered NetSentinel USB key. It is detected automatically.")
        return True
    ok, state = ctx.send("GET", f"/api/mfa/login/{tid}")
    if not ok:
        ss.pop("mfa_ticket", None)
        st.rerun()
    s = state["state"]
    reason = state.get("reason") or ""
    stage = ("fingerprint" if s == "fingerprint_scan" or reason.startswith("fingerprint") else
             "face" if s in ("face_scan", "success") or reason in
             ("face_mismatch", "liveness_failed", "timeout", "no_face_detected", "camera_unavailable",
              "camera_disconnected", "usb_removed") else "usb")
    st.markdown(_steps(s, stage, state.get("required_factors")), unsafe_allow_html=True)
    st.caption(f"Key: **{state['device_name']}** on {state['drive']}")
    if s == "usb_pin":
        with st.form("mfa_pin"):
            pin = st.text_input("USB key PIN / passphrase", type="password")
            c1, c2 = st.columns(2)
            go = c1.form_submit_button("Verify USB key", type="primary", width="stretch")
            cancel = c2.form_submit_button("Cancel", width="stretch")
        if cancel:
            ctx.send("POST", f"/api/mfa/login/{tid}/cancel")
            ss.pop("mfa_ticket", None)
            st.rerun()
        if go:
            ok, res = ctx.send("POST", f"/api/mfa/login/{tid}/usb", {"pin": pin})
            if not ok:
                st.error(str(res))
            else:
                st.rerun()
        return False                                   # no polling while the user types
    if s in ("usb_verifying", "fingerprint_scan", "face_scan"):
        def render_auth_window():
            if s == "fingerprint_scan":
                _biometric_header("fingerprint", "Touch the enrolled Windows Hello sensor", "WAITING FOR WINDOWS HELLO")
                st.caption("Windows performs the fingerprint match. NetSentinel receives only the verified Windows account SID.")
            elif s == "face_scan":
                _biometric_header("face", "Look at the camera and follow the on-screen prompt", "FACE + LIVENESS CHECK")
                img = ctx.get_bytes(f"/api/mfa/login/{tid}/frame")
                if img:
                    st.image(img, width="stretch")
                else:
                    st.caption("Starting camera…")
                p = state.get("progress", {})
                st.caption(f"Face check: {p.get('matched', 0)} / {p.get('frames', 0)} frames matched · Keep USB inserted")
            else:
                _biometric_header("usb", state["prompt"], "VERIFYING USB SECURITY KEY")
            if st.button("Cancel sign-in", key=f"mfa_cancel_{tid}", use_container_width=True):
                ctx.send("POST", f"/api/mfa/login/{tid}/cancel")
                ss.pop("mfa_ticket", None)
                st.rerun()
        _show_dialog("NetSentinel · Secure Authentication", render_auth_window)
        return True
    if s == "success":
        ok, res = ctx.send("POST", f"/api/mfa/login/{tid}/claim")
        ss.pop("mfa_ticket", None)
        if ok:
            ss.update(token=res["token"], username=res["username"], role=res["role"], must_change=res.get("must_change_password", False))
            st.success("Identity verified - opening dashboard…")
            time.sleep(0.6)
            st.rerun()
        st.error(str(res))
        return False
    msg = {"face_mismatch": "Face did not match", "liveness_failed": "Liveness check failed",
           "fingerprint_failed": "Windows fingerprint verification failed",
           "fingerprint_mismatch": "Fingerprint belongs to a different Windows account",
           "fingerprint_not_bound": "Fingerprint is not bound to this NetSentinel account",
           "usb_removed": "USB removed - sign-in cancelled", "camera_unavailable": "Webcam not available",
           "camera_disconnected": "Webcam disconnected", "no_face_detected": "No face detected",
           "rate_limited": "Too many attempts - try again later"}.get(state["reason"], f"Access denied ({state['reason']})")
    st.markdown(f'<div class="mfa-banner" style="border-left-color:#f85149"><b>❌ {msg}</b><br>'
                '<span style="color:#7f90a8">The event was logged. Use recovery login if the USB or camera is unavailable.</span></div>',
                unsafe_allow_html=True)
    if st.button("Try again"):
        ss.pop("mfa_ticket", None)
        st.rerun()
    return False


def recovery_form(ctx) -> None:
    with st.expander("Recovery login (USB lost or camera unavailable)"):
        with st.form("mfa_recovery"):
            u = st.text_input("Username")
            p = st.text_input("Password", type="password")
            c = st.text_input("One-time recovery code", placeholder="XXXX-XXXX-XXXX")
            if st.form_submit_button("Sign in with recovery code", width="stretch"):
                ok, res = ctx.send("POST", "/api/mfa/recovery-login", {"username": u, "password": p, "code": c})
                if ok:
                    st.session_state.update(token=res["token"], username=res["username"], role=res["role"],
                                            must_change=res.get("must_change_password", False))
                    st.rerun()
                st.error(str(res))


# ------------------------------------------------------------------ Security Settings page
def security_page(ctx) -> None:
    st.markdown(CSS, unsafe_allow_html=True)
    st.title("Security Settings")
    if st.session_state.get("role") != "admin":
        st.warning("Administrator role required.")
        return
    stt = ctx.get("/api/mfa/status")
    if not stt:
        st.error("USB + face API not reachable.")
        return
    cfg, sysi = stt["config"], stt["system"]
    c = st.columns(4)
    ctx.kpi(c[0], "MFA login", "ENABLED" if cfg["enabled"] else "off", "administrator policy enforced" if cfg["enabled"] else "password login allowed", "#4fb286" if cfg["enabled"] else "#e3b341")
    ctx.kpi(c[1], "Active USB keys", stt["usb_active"], f"{stt['usb_total']} registered in total")
    ctx.kpi(c[2], "Face enrolled", "yes" if stt["face_enrolled"] else "no", stt["face"].get("model_name", "") or "")
    ctx.kpi(c[3], "Recovery codes left", stt["recovery_codes_left"], "one-time codes")
    if os_name := sysi.get("platform"):
        if os_name != "windows":
            st.info("USB detection uses Windows APIs; on this OS only test folders (NS_USB_FAKE_ROOTS) are seen.")
    if not sysi["face_models_ready"]:
        st.warning("Face models are missing. Run `python -m netsentinel.tools.fetch_face_models` once (OpenCV Zoo YuNet / SFace models).")
    if sysi.get("usb_monitor_error"):
        st.error("USB monitor error: " + sysi["usb_monitor_error"])
    t_usb, t_face, t_fp, t_rec, t_hist, t_cfg = st.tabs(["USB keys", "Face", "Fingerprint", "Recovery", "Authentication history", "Policy"])

    with t_usb:
        drives = ctx.get("/api/mfa/usb/drives", []) or []
        st.subheader("Connected USB drives")
        ctx.table(ctx.df_of(drives, ["path", "label", "fs", "status", "device_name"]))
        st.subheader("Register new USB key")
        regs = [d for d in drives if d["status"] in ("no_key", "revoked", "unregistered")]
        if not regs:
            st.caption("Insert a USB flash drive (it is never formatted; one small hidden key file is added).")
        else:
            with st.form("mfa_reg"):
                drv = st.selectbox("USB drive", [d["path"] for d in regs], format_func=lambda p: next(f"{d['path']} {d['label']}" for d in regs if d["path"] == p))
                name = st.text_input("Device name", placeholder="Admin key - office")
                pin = st.text_input("Set a USB key PIN / passphrase (6+ characters; required only when PIN is selected in policy)", type="password")
                pin2 = st.text_input("Repeat PIN / passphrase", type="password")
                if st.form_submit_button("Register new USB", type="primary"):
                    if pin != pin2:
                        st.error("PINs do not match.")
                    else:
                        ok, res = ctx.send("POST", "/api/mfa/usb/register", {"drive": drv, "name": name, "pin": pin})
                        (st.success(f"Registered '{res['name']}' ({res['device_id']}). Challenge-response self-test passed.") if ok else st.error(str(res)))
        st.subheader("Registered keys")
        devs = ctx.get("/api/mfa/usb/devices", []) or []
        ctx.table(ctx.df_of(devs, ["device_id", "name", "username", "status", "created_at", "last_used_at", "revoked_at"]))
        active = [d for d in devs if d["status"] == "active"]
        if active:
            with st.form("mfa_revoke"):
                dev = st.selectbox("Revoke key", [d["device_id"] for d in active], format_func=lambda i: next(d["name"] + " - " + i for d in active if d["device_id"] == i))
                why = st.text_input("Reason", placeholder="lost / stolen / replaced")
                sure = st.checkbox("I understand this key will stop working immediately")
                if st.form_submit_button("Revoke USB key") and sure:
                    ok, res = ctx.send("POST", f"/api/mfa/usb/{dev}/revoke", {"reason": why})
                    (st.success("Revoked.") if ok else st.error(str(res)))
                    if ok:
                        st.rerun()

    with t_face:
        f = stt["face"]
        st.write("Enrolled: **yes**" if f.get("enrolled") else "Enrolled: **no**")
        if f.get("enrolled"):
            st.caption(f"{f.get('sample_count')} samples · {f.get('created_at')} · only an encrypted numeric template is stored, no photos.")
        es = ctx.get("/api/mfa/face/enroll/status", {}) or {}
        if es.get("state") == "running":
            st.markdown('<div class="mfa-scan"></div>', unsafe_allow_html=True)
            st.markdown(f"**{es['prompt']}**  ({es['samples']}/{es['needed']})")
            img = ctx.get_bytes("/api/mfa/face/enroll/frame")
            if img:
                st.image(img, width=480)
            if st.button("Cancel enrollment"):
                ctx.send("POST", "/api/mfa/face/enroll/cancel")
            time.sleep(0.4)
            st.rerun()
        else:
            if es.get("state") in ("done", "failed"):
                (st.success("Face enrolled.") if es["state"] == "done" else st.error(es.get("error") or "Enrollment failed"))
            with st.form("mfa_face"):
                consent = st.checkbox("I allow NetSentinel to use this computer's webcam now to capture face samples")
                pw = st.text_input("Your password (needed to replace an existing enrollment)", type="password") if f.get("enrolled") else ""
                if st.form_submit_button("Re-register face" if f.get("enrolled") else "Register face", type="primary"):
                    ok, res = ctx.send("POST", "/api/mfa/face/enroll/start", {"consent": consent, "password": pw})
                    if ok:
                        st.rerun()
                    st.error(str(res))
            if f.get("enrolled") and st.button("Remove face enrollment"):
                ok, res = ctx.send("DELETE", "/api/mfa/face")
                st.rerun() if ok else st.error(str(res))

    with t_fp:
        fp = stt.get("fingerprint", {})
        st.subheader("Windows Hello fingerprint")
        if fp.get("available"):
            st.success("Windows Biometric Framework is available.")
        else:
            st.warning(fp.get("reason") or "Fingerprint service or sensor is unavailable on this Windows session.")
        st.write("Bound to this NetSentinel account: **" + ("yes" if fp.get("bound") else "no") + "**")
        if fp.get("bound_at"):
            st.caption("Bound at: " + str(fp["bound_at"]))
        st.info("Binding performs a real Windows fingerprint scan. NetSentinel stores only the Windows account SID; Windows keeps the fingerprint template.")
        with st.form("mfa_fingerprint_bind"):
            consent_fp = st.checkbox("I am at this Windows PC and ready to scan my enrolled fingerprint")
            if st.form_submit_button("Bind / verify Windows Hello fingerprint", type="primary"):
                if not consent_fp:
                    st.error("Confirm that you are ready to scan.")
                else:
                    def render_fingerprint_bind():
                        _biometric_header("fingerprint", "Touch your enrolled fingerprint sensor now", "BINDING WINDOWS HELLO IDENTITY")
                        st.caption("The scan is verified by Windows Biometric Framework. NetSentinel does not read or store your fingerprint template.")
                        with st.spinner("Waiting for Windows to verify your fingerprint…"):
                            bind_ok, bind_res = ctx.send("POST", "/api/mfa/fingerprint/bind", {})
                        if bind_ok:
                            st.success("Fingerprint verified and bound to this NetSentinel account.")
                        else:
                            st.error(str(bind_res))
                        if st.button("Close", key="close_fingerprint_bind", use_container_width=True):
                            st.rerun()
                    _show_dialog("NetSentinel · Fingerprint Enrollment", render_fingerprint_bind)
                    if not getattr(st, "dialog", None) and not getattr(st, "experimental_dialog", None):
                        st.rerun()

    with t_rec:
        st.write("Recovery codes let you sign in (with your password) if the USB is lost or the webcam is unavailable. Each works once, and using one e-mails the administrator.")
        with st.form("mfa_codes"):
            pw = st.text_input("Your password", type="password")
            if st.form_submit_button("Generate new recovery codes"):
                ok, res = ctx.send("POST", "/api/mfa/recovery/codes", {"password": pw})
                if ok:
                    st.session_state["mfa_codes_once"] = res["codes"]
                else:
                    st.error(str(res))
        if st.session_state.get("mfa_codes_once"):
            st.warning("Write these down now. They are not shown again and old codes no longer work.")
            st.code("\n".join(st.session_state.pop("mfa_codes_once")))

    with t_hist:
        ctx.table(ctx.df_of(ctx.get("/api/mfa/attempts", [], limit=300), ["timestamp", "stage", "result", "reason", "username", "device_id", "client"]), 420)

    with t_cfg:
        with st.form("mfa_cfg"):
            en = st.toggle("Enable administrator-controlled MFA policy", value=bool(cfg["enabled"]))
            factor_labels = {"usb": "USB security key", "pin": "USB PIN", "fingerprint": "Windows Hello fingerprint", "face": "Face recognition"}
            factors = st.multiselect("Required login methods (USB is mandatory)",
                                     options=list(factor_labels), default=cfg.get("required_factors", ["usb", "pin", "face"]),
                                     format_func=lambda x: factor_labels[x])
            st.caption("Select USB plus at least one additional factor. PIN is optional; without PIN the USB key is unlocked using a host-protected key wrap.")
            live = st.toggle("Require face liveness when face recognition is selected", value=bool(cfg["liveness_required"]))
            thr = st.slider("Face match threshold (higher = stricter)", 0.2, 0.9, float(cfg["face_threshold"]), 0.01)
            a, b = st.columns(2)
            mf = a.number_input("Failed attempts before lockout", 3, 20, int(cfg["max_failures"]))
            lo = b.number_input("Lockout window (s)", 30, 86400, int(cfg["lockout_seconds"]))
            if st.form_submit_button("Save", type="primary"):
                ok, res = ctx.send("PUT", "/api/mfa/config", {"changes": {"enabled": en, "required_factors": factors,
                                                                         "liveness_required": live, "face_threshold": thr,
                                                                         "max_failures": int(mf), "lockout_seconds": int(lo)}})
                (st.success("Saved.") if ok else st.error(str(res)))
