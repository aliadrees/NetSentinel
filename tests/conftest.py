import pytest
from netsentinel.config import Settings
from netsentinel.db.database import Database


@pytest.fixture
def settings(tmp_path):
    return Settings(db_path=str(tmp_path / "t.db"), flush_interval=0.2, batch_size=50)


@pytest.fixture
def db(settings):
    return Database(settings.db_path)


@pytest.fixture
def mail_settings(tmp_path):
    return Settings(db_path=str(tmp_path / "m.db"), smtp_user="sender@example.com", smtp_password="app-password-123",
                    admin_email="admin@example.com", smtp_retries=1, alert_cooldown_seconds=300,
                    model_path=str(tmp_path / "model.joblib"), ml_min_windows=10**9)


@pytest.fixture
def sent():
    return []
