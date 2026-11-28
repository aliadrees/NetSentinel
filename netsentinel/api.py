
"""FastAPI backend: thin HTTP wrappers over the orchestrator and netsentinel.services.
Binds to 127.0.0.1 by default; set NS_API_TOKEN to require an X-API-Key header.
Every route except /api/health and /api/auth/login also needs a logged-in user (X-Session-Token header).
"""
from __future__ import annotations

import hmac
import os
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from netsentinel import services
from netsentinel.mfa.routes import build_router as build_mfa_router
from netsentinel.orchestrator import Orchestrator


class SettingsUpdate(BaseModel):
    changes: dict[str, Any]
    actor: str = "admin"


class LoginReq(BaseModel):
    username: str
    password: str


class ChangePasswordReq(BaseModel):
    current_password: str
    new_password: str


class NewUserReq(BaseModel):
    username: str
    password: str
    role: str = "analyst"


class Decision(BaseModel):
    actor: str = "admin"
    reason: str = ""


class UnblockReq(BaseModel):
    ip: str
    actor: str = "admin"


class StatusReq(BaseModel):
    status: str
    actor: str = "admin"


def create_app(orch: Optional[Orchestrator] = None) -> FastAPI:
    holder: dict = {"orch": orch}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if holder["orch"] is None:
            holder["orch"] = Orchestrator(capture=os.getenv("NS_CLOUD_MODE", "false").strip().lower() not in {"1", "true", "yes", "on"})
        holder["orch"].start()
        try:
            yield
        finally:
            holder["orch"].stop()

    app = FastAPI(
        title="NetSentinel API",
        version="1.0",
        lifespan=lifespan
    )

    def o() -> Orchestrator:
        return holder["orch"]

    def o_mfa():
        return holder["orch"].mfa

    def api_key(x_api_key: Optional[str] = Header(default=None)) -> None:
        token = o().s.api_token
        if token and not hmac.compare_digest(x_api_key or "", token):
            raise HTTPException(401, "invalid or missing X-API-Key")

    def user(
        x_api_key: Optional[str] = Header(default=None),
        x_session_token: Optional[str] = Header(default=None)
    ) -> dict:
        api_key(x_api_key)
        sess = o().auth.session(x_session_token)
        if not sess:
            raise HTTPException(
                401,
                "login required (missing or expired session)"
            )
        return sess

    def admin(sess: dict = Depends(user)) -> dict:
        if sess["role"] != "admin":
            raise HTTPException(403, "administrator role required")
        return sess

    app.include_router(
        build_mfa_router(o_mfa, api_key, user, admin)
    )

    D = [Depends(user)]
    AD = [Depends(admin)]
    Mins = Query(15, ge=1, le=1440)
    Anchor = Query(None)

    # -------------------------------------------------- health

    @app.get("/api/health")
    def health():
        return {"ok": True}

    # -------------------------------------------------- authentication

    @app.post("/api/auth/login", dependencies=[Depends(api_key)])
    def login(req: LoginReq, request: Request):
        client = request.client.host if request.client else "unknown"

        if o().mfa.requires_mfa((req.username or "").strip()):
            o().db.audit(
                (req.username or "")[:40],
                "auth.password_login_refused_mfa",
                client
            )
            raise HTTPException(
                403,
                "this account requires USB + face login "
                "(or recovery login if the USB is unavailable)"
            )

        res = o().auth.login(req.username, req.password, client)

        if not res["ok"]:
            raise HTTPException(401, res["error"])

        return res

    @app.post("/api/auth/logout")
    def logout(
        x_api_key: Optional[str] = Header(default=None),
        x_session_token: Optional[str] = Header(default=None)
    ):
        api_key(x_api_key)
        o().auth.logout(x_session_token)
        return {"ok": True}

    @app.get("/api/auth/me")
    def me(sess: dict = Depends(user)):
        return sess

    @app.post("/api/auth/change-password")
    def change_password(
        req: ChangePasswordReq,
        sess: dict = Depends(user)
    ):
        if not o().auth.verify_current(
            sess["username"],
            req.current_password
        ):
            o().db.audit(
                sess["username"],
                "auth.password_change_denied"
            )
            raise HTTPException(400, "current password is wrong")

        try:
            o().auth.set_password(
                sess["username"],
                req.new_password,
                sess["username"]
            )
        except ValueError as ex:
            raise HTTPException(400, str(ex))

        return {
            "ok": True,
            "note": "all sessions for this user were closed; log in again"
        }

    @app.get("/api/users", dependencies=AD)
    def users():
        return o().auth.list_users()

    @app.post("/api/users", dependencies=AD)
    def add_user(
        req: NewUserReq,
        sess: dict = Depends(admin)
    ):
        try:
            o().auth.create_user(
                req.username,
                req.password,
                req.role,
                actor=sess["username"]
            )
        except ValueError as ex:
            raise HTTPException(400, str(ex))

        return {"ok": True}

    # -------------------------------------------------- Sysmon

    @app.get("/api/sysmon/events", dependencies=D)
    def sysmon_events(
        limit: int = Query(200, ge=1, le=1000)
    ):
        from netsentinel.sysmon import collect_sysmon

        result = collect_sysmon(limit)

        o().db.audit(
            "system",
            "sysmon.events_read",
            None,
            {
                "available": result.get("available"),
                "count": len(result.get("events", []))
            }
        )

        return result

    @app.post("/api/sysmon/refresh")
    def sysmon_refresh(sess: dict = Depends(admin)):
        import os
        import getpass
        import subprocess

        from netsentinel.sysmon import collect_sysmon

        result = collect_sysmon(50)

        print("\n========== SYSMON API DEBUG ==========")
        print("PROCESS USER:", getpass.getuser())
        print("PROCESS PID:", os.getpid())

        try:
            p = subprocess.run(
                ["whoami"],
                capture_output=True,
                text=True,
                timeout=10
            )
            print("WHOAMI:", p.stdout.strip())
            print("WHOAMI ERROR:", p.stderr)
        except Exception as ex:
            print("WHOAMI EXCEPTION:", repr(ex))

        print("AVAILABLE:", result.get("available"))
        print("EVENT COUNT:", len(result.get("events", [])))
        print("ERROR:", result.get("error"))
        print("======================================\n")

        o().db.audit(
            sess["username"],
            "sysmon.manual_collection",
            None,
            {
                "available": result.get("available"),
                "count": len(result.get("events", []))
            }
        )

        return result

    @app.get("/api/security-posture", dependencies=D)
    def security_posture():
        from netsentinel.sysmon import security_posture
        return security_posture()

    @app.get("/api/sysmon/explain", dependencies=D)
    def sysmon_explain(
        event_id: int,
        process: str = "",
        command_line: str = "",
        destination_ip: str = "",
        destination_port: str = ""
    ):
        from netsentinel.sysmon import explain_event

        return explain_event({
            "event_id": event_id,
            "process": process,
            "command_line": command_line,
            "destination_ip": destination_ip,
            "destination_port": destination_port
        })

    # -------------------------------------------------- file integrity

    @app.get("/api/fim/events", dependencies=D)
    def fim_events(
        limit: int = Query(200, ge=1, le=2000)
    ):
        return o().fim.recent(limit)

    @app.post("/api/fim/scan")
    def fim_scan(sess: dict = Depends(admin)):
        if not o().s.fim_paths:
            raise HTTPException(400, "no watched paths configured")

        changes = o().fim.scan_once()

        o().db.audit(
            sess["username"],
            "fim.manual_scan",
            None,
            {"changes": len(changes)}
        )

        return {"ok": True, "changes": len(changes)}

    # -------------------------------------------------- status and analytics

    @app.get("/api/status", dependencies=D)
    def status():
        return o().status()

    @app.get("/api/overview", dependencies=D)
    def overview(
        minutes: int = Query(5, ge=1, le=1440),
        anchor: Optional[str] = Anchor
    ):
        return services.overview(o().db, minutes, anchor)

    @app.get("/api/traffic", dependencies=D)
    def traffic(
        minutes: int = Mins,
        bucket_s: int = Query(10, ge=1, le=3600),
        anchor: Optional[str] = Anchor
    ):
        return services.traffic_series(
            o().db, minutes, bucket_s, anchor
        )

    @app.get("/api/protocol-series", dependencies=D)
    def protocol_series(
        minutes: int = Mins,
        bucket_s: int = Query(30, ge=1, le=3600),
        anchor: Optional[str] = Anchor
    ):
        return services.protocol_series(
            o().db, minutes, bucket_s, anchor
        )

    @app.get("/api/protocols", dependencies=D)
    def protocols(
        minutes: int = Mins,
        anchor: Optional[str] = Anchor
    ):
        return services.protocols(o().db, minutes, anchor)

    @app.get("/api/top-talkers", dependencies=D)
    def top_talkers(
        minutes: int = Mins,
        anchor: Optional[str] = Anchor
    ):
        return services.top_talkers(
            o().db, minutes, 10, anchor
        )

    @app.get("/api/top-ports", dependencies=D)
    def top_ports(
        minutes: int = Mins,
        anchor: Optional[str] = Anchor
    ):
        return services.top_ports(
            o().db, minutes, 10, anchor
        )

    @app.get("/api/packet-sizes", dependencies=D)
    def packet_sizes(
        minutes: int = Mins,
        anchor: Optional[str] = Anchor
    ):
        return services.packet_sizes(o().db, minutes, anchor)

    @app.get("/api/events", dependencies=D)
    def events(
        limit: int = Query(100, ge=1, le=1000)
    ):
        return o().db.recent_events(limit)

    # Dedicated time-window endpoint for accurate SYN detection
    @app.get("/api/events/recent", dependencies=D)
    def recent_events(
        seconds: int = Query(60, ge=1, le=300)
    ):
        return o().db.recent_events_since(seconds)

    @app.get("/api/suspicious-ips", dependencies=D)
    def suspicious():
        return services.suspicious_ips(o().db)

    @app.get("/api/severity-counts", dependencies=D)
    def severity_counts():
        return services.severity_counts(o().db)

    @app.get("/api/detections", dependencies=D)
    def detections(
        limit: int = Query(200, ge=1, le=2000)
    ):
        return o().db.recent_scores(limit)

    @app.get("/api/agents", dependencies=D)
    def agents():
        return {
            "live": o().status(),
            "history": services.agent_summary(o().db)
        }

    @app.get("/api/activities", dependencies=D)
    def activities(
        limit: int = Query(200, ge=1, le=2000),
        agent: Optional[str] = None
    ):
        return o().db.recent_activities(limit, agent)

    # -------------------------------------------------- incidents

    @app.get("/api/incidents", dependencies=D)
    def incidents(
        limit: int = Query(200, ge=1, le=2000),
        status: Optional[str] = None,
        severity: Optional[str] = None
    ):
        return o().db.list_incidents(
            limit,
            status,
            severity
        )

    @app.get("/api/incidents/{incident_id}", dependencies=D)
    def incident(incident_id: str):
        d = services.incident_detail(o().db, incident_id)

        if not d:
            raise HTTPException(404, "incident not found")

        return d

    @app.post("/api/incidents/{incident_id}/status", dependencies=D)
    def set_status(
        incident_id: str,
        req: StatusReq,
        sess: dict = Depends(user)
    ):
        if req.status not in (
            "Open",
            "Investigating",
            "Resolved",
            "FalsePositive"
        ):
            raise HTTPException(400, "invalid status")

        if not o().db.get_incident(incident_id):
            raise HTTPException(404, "incident not found")

        o().db.update_incident(
            incident_id,
            {"status": req.status}
        )

        o().db.audit(
            sess["username"],
            "incident.status",
            incident_id,
            {"status": req.status}
        )

        return {"ok": True}

    # -------------------------------------------------- emails

    @app.get("/api/emails", dependencies=D)
    def emails(
        limit: int = Query(200, ge=1, le=2000)
    ):
        return o().db.list_notifications(limit)

    @app.get("/api/emails/stats", dependencies=D)
    def email_stats():
        return services.email_stats(o().db)

    @app.post("/api/emails/test")
    def email_test(
        req: Decision,
        sess: dict = Depends(admin)
    ):
        return o().emailer.send_test(sess["username"])

    # -------------------------------------------------- responses

    @app.get("/api/responses", dependencies=D)
    def responses(
        limit: int = Query(200, ge=1, le=2000)
    ):
        return {
            "actions": o().db.list_actions(limit),
            "active_blocks": o().responder.active_blocks(),
            "blocking_enabled": o().responder.blocking_enabled()
        }

    def _check(res: dict):
        if not res.get("ok"):
            raise HTTPException(
                400,
                res.get("error", "failed")
            )
        return res

    @app.post("/api/responses/{action_id}/approve")
    def approve(
        action_id: str,
        req: Decision,
        sess: dict = Depends(admin)
    ):
        return _check(
            o().responder.approve(
                action_id,
                sess["username"]
            )
        )

    @app.post("/api/responses/{action_id}/reject")
    def reject(
        action_id: str,
        req: Decision,
        sess: dict = Depends(admin)
    ):
        return _check(
            o().responder.reject(
                action_id,
                sess["username"],
                req.reason
            )
        )

    @app.post("/api/responses/unblock")
    def unblock(
        req: UnblockReq,
        sess: dict = Depends(admin)
    ):
        return _check(
            o().responder.unblock(
                req.ip,
                sess["username"]
            )
        )

    # -------------------------------------------------- audit and settings

    @app.get("/api/audit", dependencies=D)
    def audit(
        limit: int = Query(200, ge=1, le=2000)
    ):
        return o().db.recent_audit(limit)

    @app.get("/api/settings", dependencies=D)
    def get_settings():
        return o().settings_view()

    @app.put("/api/settings")
    def put_settings(
        req: SettingsUpdate,
        sess: dict = Depends(admin)
    ):
        try:
            return o().update_settings(
                req.changes,
                sess["username"]
            )
        except (ValueError, TypeError) as ex:
            raise HTTPException(400, str(ex))

    @app.get("/api/metrics", dependencies=D)
    def metrics():
        return {
            "evaluation": o().db.get_setting("evaluation_results"),
            "email": services.email_stats(o().db)
        }

    @app.get("/api/logs", dependencies=D)
    def logs(
        lines: int = Query(200, ge=1, le=2000)
    ):
        return {
            "lines": services.log_tail(o().s.log_file, lines)
        }

    @app.get(
        "/api/export/{table}",
        dependencies=D,
        response_class=PlainTextResponse
    )
    def export(table: str):
        try:
            return services.export_csv(o().db, table)
        except ValueError:
            raise HTTPException(404, "unknown table")

    return app


app = create_app()
