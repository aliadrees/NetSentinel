"""Pydantic models shared by all agents."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12].upper()}"


class NetworkEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: new_id("EVT"))
    timestamp: str = Field(default_factory=utcnow_iso)
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str                      # TCP / UDP / ICMP / ICMPv6 / ARP / OTHER
    tcp_flags: Optional[str] = None    # e.g. "S", "SA", "R"
    length: int = 0
    ttl: Optional[int] = None
    iface: Optional[str] = None
