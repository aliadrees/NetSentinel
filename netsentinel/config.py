"""Environment-based configuration. Secrets come only from env vars / .env."""
from __future__ import annotations

import os
from functools import lru_cache

from dotenv import load_dotenv
from pydantic import BaseModel, Field, field_validator

load_dotenv()


def _env(name: str, default: str = "") -> str:
    return os.getenv(f"NS_{name}", default)


def _bool(name: str, default: str = "false") -> bool:
    return _env(name, default).strip().lower() in {"1", "true", "yes", "on"}


class Settings(BaseModel):
    db_path: str = Field(default_factory=lambda: _env("DB_PATH", "data/netsentinel.db"))
    log_level: str = Field(default_factory=lambda: _env("LOG_LEVEL", "INFO"))
    log_file: str = Field(default_factory=lambda: _env("LOG_FILE", "logs/netsentinel.log"))

    capture_iface: str | None = Field(default_factory=lambda: _env("CAPTURE_IFACE") or None)
    bpf_filter: str = Field(default_factory=lambda: _env("BPF_FILTER", "ip or ip6 or arp"))
    queue_size: int = Field(default_factory=lambda: int(_env("QUEUE_SIZE", "20000")))
    batch_size: int = Field(default_factory=lambda: int(_env("BATCH_SIZE", "200")))
    flush_interval: float = Field(default_factory=lambda: float(_env("FLUSH_INTERVAL", "1.0")))

    smtp_host: str = Field(default_factory=lambda: _env("SMTP_HOST", "smtp.gmail.com"))
    smtp_port: int = Field(default_factory=lambda: int(_env("SMTP_PORT", "587")))
    smtp_user: str = Field(default_factory=lambda: _env("SMTP_USER"))
    smtp_password: str = Field(default_factory=lambda: _env("SMTP_PASSWORD"), repr=False)
    admin_email: str = Field(default_factory=lambda: _env("ADMIN_EMAIL"))
    alert_min_severity: str = Field(default_factory=lambda: _env("ALERT_MIN_SEVERITY", "High"))
    alert_cooldown_seconds: int = Field(default_factory=lambda: int(_env("ALERT_COOLDOWN_SECONDS", "300")))

    blocking_enabled: bool = Field(default_factory=lambda: _bool("BLOCKING_ENABLED", "false"))
    protected_ips: list[str] = Field(
        default_factory=lambda: [i.strip() for i in _env("PROTECTED_IPS", "127.0.0.1").split(",") if i.strip()]
    )

    # --- SMTP transport / API / dashboard ---
    smtp_security: str = Field(default_factory=lambda: _env("SMTP_SECURITY", "starttls").lower())  # starttls|ssl|none
    smtp_retries: int = Field(default_factory=lambda: int(_env("SMTP_RETRIES", "3")))
    api_host: str = Field(default_factory=lambda: _env("API_HOST", "127.0.0.1"))
    api_port: int = Field(default_factory=lambda: int(_env("API_PORT", "8000")))
    api_token: str = Field(default_factory=lambda: _env("API_TOKEN"), repr=False)
    dashboard_port: int = Field(default_factory=lambda: int(_env("DASHBOARD_PORT", "8501")))

    # --- Detection thresholds (all adjustable at runtime from the dashboard) ---
    window_seconds: int = Field(default_factory=lambda: int(_env("WINDOW_SECONDS", "10")))
    portscan_ports: int = Field(default_factory=lambda: int(_env("PORTSCAN_PORTS", "15")))
    slow_window_seconds: int = Field(default_factory=lambda: int(_env("SLOW_WINDOW_SECONDS", "120")))
    slow_portscan_ports: int = Field(default_factory=lambda: int(_env("SLOW_PORTSCAN_PORTS", "40")))
    sweep_hosts: int = Field(default_factory=lambda: int(_env("SWEEP_HOSTS", "20")))
    conn_rate: int = Field(default_factory=lambda: int(_env("CONN_RATE", "30")))
    volume_pps: int = Field(default_factory=lambda: int(_env("VOLUME_PPS", "500")))
    detection_cooldown_seconds: int = Field(default_factory=lambda: int(_env("DETECTION_COOLDOWN", "60")))
    correlation_window_seconds: int = Field(default_factory=lambda: int(_env("CORRELATION_WINDOW", "600")))

    # --- Machine learning (Isolation Forest) ---
    ml_enabled: bool = Field(default_factory=lambda: _bool("ML_ENABLED", "true"))
    ml_min_windows: int = Field(default_factory=lambda: int(_env("ML_MIN_WINDOWS", "150")))
    ml_contamination: float = Field(default_factory=lambda: float(_env("ML_CONTAMINATION", "0.01")))
    model_path: str = Field(default_factory=lambda: _env("MODEL_PATH", "data/iforest.joblib"))

    # --- File integrity monitoring ---
    fim_paths: list[str] = Field(default_factory=lambda: [i.strip() for i in _env("FIM_PATHS").split(";") if i.strip()])
    fim_interval_seconds: int = Field(default_factory=lambda: int(_env("FIM_INTERVAL", "10")))
    fim_full_hash_seconds: int = Field(default_factory=lambda: int(_env("FIM_FULL_HASH_SECONDS", "3600")))
    fim_exclude: list[str] = Field(default_factory=lambda: [
        i.strip() for i in _env("FIM_EXCLUDE", "__pycache__;.git;*.pyc;*.tmp;*.swp;*~;~$*;*.db;*.db-wal;*.db-shm;*.log").split(";")
        if i.strip()])
    fim_alert_min_severity: str = Field(default_factory=lambda: _env("FIM_ALERT_MIN_SEVERITY", "Low"))
    fim_email_min_gap_seconds: int = Field(default_factory=lambda: int(_env("FIM_EMAIL_MIN_GAP", "30")))
    fim_max_files: int = Field(default_factory=lambda: int(_env("FIM_MAX_FILES", "50000")))

    # --- Dashboard login ---
    login_max_failures: int = Field(default_factory=lambda: int(_env("LOGIN_MAX_FAILURES", "5")))
    login_lockout_seconds: int = Field(default_factory=lambda: int(_env("LOGIN_LOCKOUT_SECONDS", "300")))
    session_timeout_seconds: int = Field(default_factory=lambda: int(_env("SESSION_TIMEOUT", "1800")))

    # --- USB + face two-factor authentication (all optional) ---
    face_model_dir: str = Field(default_factory=lambda: _env("FACE_MODEL_DIR", "data/models"))
    mfa_secret_path: str = Field(default_factory=lambda: _env("MFA_SECRET_PATH", "data/mfa_secret.key"))
    camera_index: int = Field(default_factory=lambda: int(_env("CAMERA_INDEX", "0")))
    usb_poll_interval: float = Field(default_factory=lambda: float(_env("USB_POLL_INTERVAL", "1.0")))
    mfa_monitor_usb: bool = Field(default_factory=lambda: _bool("MFA_MONITOR_USB", "true"))

    @field_validator("log_level")
    @classmethod
    def _level(cls, v: str) -> str:
        v = v.upper()
        if v not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError(f"invalid log level {v}")
        return v

    @property
    def email_configured(self) -> bool:
        return bool(self.smtp_user and self.smtp_password and self.admin_email)


@lru_cache
def get_settings() -> Settings:
    return Settings()
