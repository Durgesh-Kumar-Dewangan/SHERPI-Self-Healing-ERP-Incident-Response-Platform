import os, tempfile
os.environ["DATABASE_URL"] = f"sqlite:///{tempfile.mkdtemp()}/test.db"
import pytest
from fastapi.testclient import TestClient
from app.main import app, SIM, seed
from app.db import Base, engine, SessionLocal

H = lambda t: {"Authorization": f"Bearer dev-{t}"}
@pytest.fixture
def c():
    Base.metadata.drop_all(engine); Base.metadata.create_all(engine)
    with SessionLocal() as db: seed(db)
    SIM.reset(); yield TestClient(app)

LOGS = """2026-12-04T10:41:02Z ERROR purchase-order psycopg2.OperationalError: connection pool exhausted (max=20)
Traceback (most recent call last):
  File "po.py", line 10, in create
2026-12-04T10:41:03Z ERROR purchase-order QueuePool limit of size 20 reached
2026-12-04T10:41:09Z WARN database too many connections for role erp_app
2026-12-04T10:41:10Z ERROR purchase-order connection pool exhausted (max=20)
2026-12-04T10:41:11Z INFO notification heartbeat ok"""
def mk(c, logs=LOGS, service="purchase-order", **kw):
    r = c.post("/api/v1/incidents", json=dict(title="PO service returning 500", service=service, logs=logs, **kw), headers=H("operator")); assert r.status_code == 201, r.text; return r.json()
def investigate(c, id):
    for p in ("analyse", "classify", "root-cause", "remediation-plan"): assert c.post(f"/api/v1/incidents/{id}/{p}", headers=H("operator")).status_code == 200
