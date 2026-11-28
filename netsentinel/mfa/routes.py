"""HTTP API for USB + face authentication, mounted under /api/mfa by api.create_app.

Login-stage routes need only the X-API-Key (like /api/auth/login: nobody has a session yet). Everything that
manages devices, faces, settings or recovery codes needs an administrator session.
"""
from __future__ import annotations

from typing import Callable, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel

from netsentinel.mfa.service import MfaError, MfaService


class BeginReq(BaseModel):
    drive: str


class PinReq(BaseModel):
    pin: str


class RegisterReq(BaseModel):
    drive: str
    name: str
    pin: str


class RevokeReq(BaseModel):
    reason: str = ""


class EnrollReq(BaseModel):
    consent: bool = False
    password: str = ""         # required when replacing an existing face enrollment


class RecoveryReq(BaseModel):
    username: str
    password: str
    code: str


class CodesReq(BaseModel):
    password: str


class ConfigReq(BaseModel):
    changes: dict


def build_router(get_service: Callable[[], MfaService], api_key: Callable, user: Callable, admin: Callable) -> APIRouter:
    r = APIRouter(prefix="/api/mfa")
    svc = get_service

    def guard(fn, *a, **kw):
        try:
            return fn(*a, **kw)
        except MfaError as ex:
            raise HTTPException(400, str(ex))

    def client(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    # ------------------------------------------------ login stage (API key only)
    @r.get("/login/overview", dependencies=[Depends(api_key)])
    def overview():
        return svc().login_overview()

    @r.post("/login/begin", dependencies=[Depends(api_key)])
    def begin(req: BeginReq, request: Request):
        return guard(svc().begin_login, req.drive, client(request))

    @r.post("/login/{ticket}/usb", dependencies=[Depends(api_key)])
    def usb(ticket: str, req: PinReq):
        return guard(svc().verify_usb, ticket, req.pin)

    @r.get("/login/{ticket}", dependencies=[Depends(api_key)])
    def state(ticket: str):
        return guard(svc().login_state, ticket)

    @r.get("/login/{ticket}/frame", dependencies=[Depends(api_key)])
    def frame(ticket: str):
        jpg = guard(svc().login_frame, ticket)
        return Response(jpg or b"", media_type="image/jpeg", status_code=200 if jpg else 204)

    @r.post("/login/{ticket}/cancel", dependencies=[Depends(api_key)])
    def cancel(ticket: str):
        return guard(svc().cancel_login, ticket)

    @r.post("/login/{ticket}/claim", dependencies=[Depends(api_key)])
    def claim(ticket: str, request: Request):
        return guard(svc().claim, ticket, client(request))

    @r.post("/recovery-login", dependencies=[Depends(api_key)])
    def recovery_login(req: RecoveryReq, request: Request):
        return guard(svc().recovery_login, req.username, req.password, req.code, client(request))

    # ------------------------------------------------ administrator routes
    @r.get("/status")
    def my_status(sess: dict = Depends(user)):
        s = svc()
        return {**s.user_status(sess["username"]), "config": s.get_config(), "system": s.system_info(),
                "face": s.face_status(sess["username"]), "fingerprint": s.fingerprint_status(sess["username"])}

    @r.post("/fingerprint/bind")
    def bind_fingerprint(sess: dict = Depends(admin)):
        """Bind this admin account to the Windows Hello fingerprint after a live scan."""
        return guard(svc().bind_fingerprint, sess)

    @r.get("/config")
    def get_config(sess: dict = Depends(admin)):
        return svc().get_config()

    @r.put("/config")
    def put_config(req: ConfigReq, sess: dict = Depends(admin)):
        return guard(svc().update_config, req.changes, sess)

    @r.get("/usb/drives")
    def drives(sess: dict = Depends(admin)):
        return svc().drives()

    @r.get("/usb/devices")
    def devices(sess: dict = Depends(admin)):
        return svc().list_devices()

    @r.post("/usb/register")
    def register(req: RegisterReq, sess: dict = Depends(admin)):
        return guard(svc().register_usb, sess, req.drive, req.name, req.pin)

    @r.post("/usb/{device_id}/revoke")
    def revoke(device_id: str, req: RevokeReq, sess: dict = Depends(admin)):
        return guard(svc().revoke_device, sess, device_id, req.reason)

    @r.post("/face/enroll/start")
    def enroll_start(req: EnrollReq, sess: dict = Depends(admin)):
        s = svc()
        if s.face_status(sess["username"])["enrolled"]:       # re-enrollment needs the password again
            if not s.auth.verify_current(sess["username"], req.password):
                s.db.audit(sess["username"], "mfa.face_reenroll_denied")
                raise HTTPException(400, "password required to replace an existing face enrollment")
        return guard(s.start_enrollment, sess, req.consent)

    @r.get("/face/enroll/status")
    def enroll_status(sess: dict = Depends(admin)):
        return svc().enroll_state()

    @r.get("/face/enroll/frame")
    def enroll_frame(sess: dict = Depends(admin)):
        jpg = svc().enroll_frame()
        return Response(jpg or b"", media_type="image/jpeg", status_code=200 if jpg else 204)

    @r.post("/face/enroll/cancel")
    def enroll_cancel(sess: dict = Depends(admin)):
        return svc().cancel_enrollment()

    @r.delete("/face")
    def face_remove(sess: dict = Depends(admin)):
        guard(svc().remove_face, sess, sess["username"])
        return {"ok": True}

    @r.post("/recovery/codes")
    def new_codes(req: CodesReq, sess: dict = Depends(admin)):
        s = svc()
        if not s.auth.verify_current(sess["username"], req.password):
            s.db.audit(sess["username"], "mfa.recovery_codes_denied")
            raise HTTPException(400, "current password is wrong")
        return {"codes": guard(s.generate_recovery_codes, sess),
                "note": "Shown once. Store them offline; each works once. Older unused codes are now void."}

    @r.get("/attempts")
    def attempts(limit: int = Query(200, ge=1, le=2000), sess: dict = Depends(admin)):
        return svc().recent_attempts(limit)

    return r
