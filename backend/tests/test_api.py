from sqlalchemy import select
from app import core, providers as prov
from app.db import SessionLocal, Credential
from .conftest import H, mk, investigate, LOGS

def test_health(c): assert c.get("/api/v1/health").json()["status"] == "ok"

def test_auth_and_roles(c):
    assert c.get("/api/v1/incidents").status_code == 401
    assert c.post("/api/v1/incidents", json=dict(title="abc", service="payment"), headers=H("viewer")).status_code == 403
    assert c.get("/api/v1/ai/settings", headers=H("operator")).status_code == 403

def test_incident_registration_and_severity_rule(c):
    i = mk(c); assert i["id"] == "INC-1001" and i["severity"] == 1 and i["severity_reason"].startswith("S1-a")
    quiet = mk(c, logs="", service="notification"); assert quiet["severity"] == 4 and "S4-a" in quiet["severity_reason"]
    assert len(c.get("/api/v1/incidents", headers=H("viewer")).json()) == 2
    assert c.post("/api/v1/incidents", json=dict(title="abc", service="nope"), headers=H("operator")).status_code == 422

def test_log_parsing_text_json_stack():
    logs = core.parse_logs(LOGS + '\n{"ts":"t","level":"error","service":"payment","message":"charge failed"}')
    assert logs[0]["fields"]["stack"] and logs[-1]["service"] == "payment" and logs[-1]["level"] == "ERROR"

def test_log_ingestion_and_severity_reevaluation(c):
    i = mk(c, logs="", service="payment"); assert i["severity"] == 4
    r = c.post(f"/api/v1/incidents/{i['id']}/logs", json=dict(events=[dict(ts="t", level="ERROR", service="payment", message="charge failed")] * 3), headers=H("operator")).json()
    assert r["ingested"] == 3 and r["severity"] == 1
    assert any(e["event"] == "Severity re-evaluated" for e in c.get(f"/api/v1/incidents/{i['id']}/audit", headers=H("viewer")).json())

def test_classification_separates_facts_and_hypotheses(c):
    i = mk(c); c.post(f"/api/v1/incidents/{i['id']}/classify", headers=H("operator"))
    a = c.get(f"/api/v1/incidents/{i['id']}/analysis", headers=H("viewer")).json()["classification"]
    assert a["category"] == "Database" and a["facts"][0]["evidence_ids"] and a["hypotheses"] and "database" in a["affected_services"]

def test_rca_is_grounded_and_handles_missing_evidence(c):
    i = mk(c); r = c.post(f"/api/v1/incidents/{i['id']}/root-cause", headers=H("operator")).json()
    logs = {l["id"] for l in c.get(f"/api/v1/incidents/{i['id']}/logs", headers=H("viewer")).json()}
    assert r["causes"][0]["pattern"] == "db_pool" and set(r["causes"][0]["evidence_ids"]) <= logs and r["provider"] == "deterministic"
    empty = mk(c, logs="", service="inventory"); e = c.post(f"/api/v1/incidents/{empty['id']}/root-cause", headers=H("operator")).json()
    assert e["insufficient_evidence"] and not e["causes"]

def test_grounding_check_rejects_invented_evidence():
    from app.main import grounded
    assert grounded("Pool exhausted [L1][L2]", [1, 2, 3]) and not grounded("See [L99]", [1]) and not grounded("no citations", [1])

def test_knowledge_search_and_versions(c):
    assert c.get("/api/v1/knowledge/search?q=connection pool", headers=H("viewer")).json()[0]["slug"] == "RB-DB-007"
    assert len(c.get("/api/v1/runbooks", headers=H("viewer")).json()) == 10
    d = dict(slug="RB-DB-007", title="Pool v2", body="new steps pool", tags=["pool"], kind="runbook")
    assert c.post("/api/v1/knowledge/documents", json=d, headers=H("operator")).json()["version"] == 2
    assert [x for x in c.get("/api/v1/runbooks", headers=H("viewer")).json() if x["slug"] == "RB-DB-007"][0]["title"] == "Pool v2"

def test_evidence_links_logs_and_runbooks(c):
    i = mk(c); ev = c.post(f"/api/v1/incidents/{i['id']}/analyse", headers=H("operator")).json()
    assert {e["kind"] for e in ev} == {"log_group", "knowledge"}

def test_planning_uses_registry_and_risk_classes(c):
    i = mk(c); investigate(c, i["id"]); rems = c.get(f"/api/v1/incidents/{i['id']}/remediation", headers=H("viewer")).json()
    assert [r["action"] for r in rems] == ["refresh_pool"] and rems[0]["risk_class"] == "sensitive"
    p = rems[0]["plan"]; assert p["evidence_ids"] and p["rollback"] and p["preconditions"] and p["verification"]
    assert core.classify_action("drop_database") == "prohibited" and core.classify_action("made_up") == "prohibited"
    assert core.classify_action("retry_failed_requests") == "low" and core.classify_action("request_diagnostics") == "readonly"

def test_full_flow_approval_execution_idempotency_verify_audit(c):
    i = mk(c); id = i["id"]; investigate(c, id); c.post("/api/v1/simulator/inject", json=dict(service="purchase-order", pattern="db_pool"), headers=H("admin"))
    rid = c.get(f"/api/v1/incidents/{id}/remediation", headers=H("viewer")).json()[0]["id"]
    r = c.post(f"/api/v1/remediation/{rid}/execute", headers=H("operator")); assert r.status_code == 202       # paused
    assert c.get("/api/v1/simulator/state", headers=H("viewer")).json()["purchase-order"]["fault"] == "db_pool"  # nothing ran yet
    ap = c.get("/api/v1/approvals/pending", headers=H("viewer")).json(); assert len(ap) == 1
    assert c.post(f"/api/v1/approvals/{ap[0]['id']}/decision", json=dict(decision="approve"), headers=H("operator")).status_code == 403
    d = c.post(f"/api/v1/approvals/{ap[0]['id']}/decision", json=dict(decision="approve", note="ok"), headers=H("approver")).json()
    assert d["approval"]["decided_by"] == "alice" and d["remediation"]["status"] == "executed"
    assert d["remediation"]["before"]["error_rate"] == 0.31 and d["remediation"]["after"]["error_rate"] < 0.02
    again = c.post(f"/api/v1/remediation/{rid}/execute", headers=H("operator")).json(); assert again["idempotent"] is True
    assert c.post(f"/api/v1/approvals/{ap[0]['id']}/decision", json=dict(decision="approve"), headers=H("approver")).status_code == 409
    v = c.post(f"/api/v1/incidents/{id}/verify", headers=H("operator")).json(); assert v["result"] == "resolved"
    assert c.get(f"/api/v1/incidents/{id}", headers=H("viewer")).json()["status"] == "resolved"
    ev = [e["event"] for e in c.get(f"/api/v1/incidents/{id}/audit", headers=H("viewer")).json()]
    for need in ["Incident received", "Classification completed", "Root cause analysis completed", "Approval requested", "Approval approved", "Remediation executed", "Recovery verified"]: assert need in ev
    s = c.get("/api/v1/stats", headers=H("viewer")).json(); assert s["resolved"] == 1 and s["recovery_success_rate"] == 1.0 and s["pending_approvals"] == 0

def test_rejection_blocks_execution(c):
    i = mk(c); investigate(c, i["id"]); rid = c.get(f"/api/v1/incidents/{i['id']}/remediation", headers=H("viewer")).json()[0]["id"]
    c.post(f"/api/v1/remediation/{rid}/execute", headers=H("operator")); aid = c.get("/api/v1/approvals/pending", headers=H("viewer")).json()[0]["id"]
    assert c.post(f"/api/v1/approvals/{aid}/decision", json=dict(decision="reject"), headers=H("approver")).json()["remediation"]["status"] == "rejected"
    assert c.post(f"/api/v1/remediation/{rid}/execute", headers=H("operator")).status_code == 409
    assert c.get("/api/v1/simulator/state", headers=H("viewer")).json()["purchase-order"]["healthy"] is True

def test_low_risk_runs_without_approval_and_retry_policy(c):
    logs = "2026-12-04T10:00:00Z ERROR payment 504 Gateway Timeout from erp\n2026-12-04T10:00:01Z ERROR payment upstream request timed out after 8000ms\n2026-12-04T10:00:02Z ERROR payment deadline exceeded"
    i = mk(c, logs=logs, service="payment"); investigate(c, i["id"]); c.post("/api/v1/simulator/inject", json=dict(service="payment", pattern="api_timeout"), headers=H("admin"))
    rid = c.get(f"/api/v1/incidents/{i['id']}/remediation", headers=H("viewer")).json()[0]["id"]
    c.post("/api/v1/simulator/transient/2", headers=H("admin"))               # two transient failures, third attempt succeeds
    r = c.post(f"/api/v1/remediation/{rid}/execute", headers=H("operator")); assert r.status_code == 200 and r.json()["status"] == "executed" and r.json()["result"]["attempts"] == 3
    j = mk(c, logs=logs, service="payment"); investigate(c, j["id"]); rid2 = c.get(f"/api/v1/incidents/{j['id']}/remediation", headers=H("viewer")).json()[0]["id"]
    c.post("/api/v1/simulator/transient/5", headers=H("admin"))
    assert c.post(f"/api/v1/remediation/{rid2}/execute", headers=H("operator")).json()["status"] == "failed"

def test_rollback_restores_state(c):
    i = mk(c); investigate(c, i["id"]); c.post("/api/v1/simulator/inject", json=dict(service="purchase-order", pattern="db_pool"), headers=H("admin"))
    rid = c.get(f"/api/v1/incidents/{i['id']}/remediation", headers=H("viewer")).json()[0]["id"]; c.post(f"/api/v1/remediation/{rid}/execute", headers=H("operator"))
    c.post(f"/api/v1/approvals/{c.get('/api/v1/approvals/pending', headers=H('viewer')).json()[0]['id']}/decision", json=dict(decision="approve"), headers=H("approver"))
    assert c.post(f"/api/v1/remediation/{rid}/rollback", headers=H("operator")).status_code == 403
    assert c.post(f"/api/v1/remediation/{rid}/rollback", headers=H("approver")).json()["status"] == "rolled_back"
    assert c.get("/api/v1/simulator/state", headers=H("viewer")).json()["purchase-order"]["fault"] == "db_pool"

def test_verification_never_claims_success_without_execution(c):
    i = mk(c); assert c.post(f"/api/v1/incidents/{i['id']}/verify", headers=H("operator")).json()["result"] == "awaiting_investigation"
    assert c.patch(f"/api/v1/incidents/{i['id']}", json=dict(status="resolved"), headers=H("operator")).status_code == 409

def test_unfixable_incident_escalates(c):
    logs = "2026-12-04T10:00:00Z ERROR notification DNS resolution failed for smtp\n2026-12-04T10:00:01Z ERROR notification connection reset by peer"
    i = mk(c, logs=logs, service="notification"); investigate(c, i["id"]); c.post("/api/v1/simulator/inject", json=dict(service="notification", pattern="network"), headers=H("admin"))
    rid = c.get(f"/api/v1/incidents/{i['id']}/remediation", headers=H("viewer")).json()[0]["id"]
    c.post(f"/api/v1/remediation/{rid}/execute", headers=H("operator"))
    v = c.post(f"/api/v1/incidents/{i['id']}/verify", headers=H("operator")).json()
    assert v["result"] == "verification_failed"                                    # escalate cannot heal; no false success
    assert c.get(f"/api/v1/incidents/{i['id']}", headers=H("viewer")).json()["status"] == "escalated"

def test_reports(c):
    i = mk(c); assert c.get(f"/api/v1/incidents/{i['id']}/report", headers=H("viewer")).json()["incident"]["id"] == i["id"]
    assert c.get(f"/api/v1/incidents/{i['id']}/report?format=csv", headers=H("viewer")).text.startswith("time,actor")
    assert c.get(f"/api/v1/incidents/{i['id']}/report?format=pdf", headers=H("viewer")).content[:4] == b"%PDF"

# ---------- BYOK ----------
KEY = "sk-test-1234567890abcdef"
def save(c, **kw): return c.post("/api/v1/ai/settings", json=dict(fallback="openai", fb_model="gpt-x", api_key=KEY, **kw), headers=H("admin"))

def test_byok_key_is_masked_encrypted_and_deletable(c):
    r = save(c); assert r.status_code == 200 and KEY not in r.text and r.json()["credentials"][0]["masked"] == "••••cdef"
    assert KEY not in c.get("/api/v1/ai/settings", headers=H("admin")).text
    with SessionLocal() as db:
        cred = db.scalar(select(Credential)); assert cred.enc_key != KEY and KEY not in cred.enc_key and prov.decrypt(cred.enc_key) == KEY
    assert c.delete(f"/api/v1/ai/credentials/{r.json()['credentials'][0]['id']}", headers=H("admin")).status_code == 204
    assert c.get("/api/v1/ai/settings", headers=H("admin")).json()["credentials"] == []

def test_byok_requires_consent_and_key(c):
    assert save(c, fallback_enabled=True).status_code == 422                      # no consent
    assert c.post("/api/v1/ai/settings", json=dict(fallback="openai", fallback_enabled=True, consent_costs=True), headers=H("admin")).status_code == 422  # no key
    assert save(c, fallback_enabled=True, consent_costs=True).json()["fallback_status"] == "active"

def test_provider_tests_give_clear_errors_without_leaking_keys(c):
    t = c.post("/api/v1/ai/providers/test", json=dict(provider="ollama"), headers=H("admin")).json()
    assert t["ok"] is False and "ollama serve" in t["detail"]
    assert c.post("/api/v1/ai/providers/test", json=dict(provider="openai"), headers=H("admin")).json()["detail"] == "No key saved for this provider"
    save(c); t = c.post("/api/v1/ai/providers/test", json=dict(provider="openai"), headers=H("admin")).json()
    assert KEY not in str(t) and "last_tested" not in t and t["tested_at"]
    assert KEY not in c.get("/api/v1/ai/settings", headers=H("admin")).json()["status"]

def test_fallback_routing_records_failures_and_uses_deterministic(c, monkeypatch):
    save(c, fallback_enabled=True, consent_costs=True); i = mk(c)
    def boom(self, p): raise prov.ProviderError(f"Provider call failed using {KEY}")
    monkeypatch.setattr(prov.OpenAICompat, "generate", boom)
    r = c.post(f"/api/v1/incidents/{i['id']}/root-cause", headers=H("operator")).json()
    assert r["provider"] == "deterministic" and [f["provider"] for f in r["provider_failures"]] == ["ollama", "openai"] and KEY not in str(r)

def test_fallback_provider_used_when_grounded(c, monkeypatch):
    save(c, fallback_enabled=True, consent_costs=True); i = mk(c)
    ids = [l["id"] for l in c.get(f"/api/v1/incidents/{i['id']}/logs", headers=H("viewer")).json()][:2]
    monkeypatch.setattr(prov.OpenAICompat, "generate", lambda self, p: f"Pool exhausted [L{ids[0]}] [L{ids[1]}].")
    r = c.post(f"/api/v1/incidents/{i['id']}/root-cause", headers=H("operator")).json(); assert r["provider"] == "openai" and "Pool exhausted" in r["narrative"]
    monkeypatch.setattr(prov.OpenAICompat, "generate", lambda self, p: "Made up [L9999].")
    r = c.post(f"/api/v1/incidents/{i['id']}/root-cause", headers=H("operator")).json(); assert r["provider"] == "deterministic"

def test_no_external_call_when_fallback_disabled(c, monkeypatch):
    save(c); called = []                                                             # key saved but fallback NOT enabled
    monkeypatch.setattr(prov.OpenAICompat, "generate", lambda self, p: called.append(1) or "x [L1]")
    i = mk(c); c.post(f"/api/v1/incidents/{i['id']}/root-cause", headers=H("operator")); assert not called
