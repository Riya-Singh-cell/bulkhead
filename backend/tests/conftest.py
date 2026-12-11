import os
import tempfile
from pathlib import Path
from uuid import uuid4


_test_database = Path(tempfile.gettempdir()) / f"bulkhead-test-{uuid4().hex}.db"
os.environ["DATABASE_URL"] = f"sqlite:///{_test_database.as_posix()}"


def pytest_sessionfinish(session, exitstatus):
    if _test_database.exists():
        from app.core.database import engine

        engine.dispose()
        _test_database.unlink()
