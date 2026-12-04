"""FastAPI app: /api/v1. Roles: viewer < operator < approver < admin (tokens from API_TOKENS env)."""
import os, io, csv, json, time, logging, re
from typing import Literal, Optional
from fastapi import FastAPI, Depends, Header, HTTPException, Response, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import select, func, desc
from sqlalchemy.orm import Session
from . import core, providers as prov
from .db import *

logging.basicConfig(level=logging.INFO, format='{"t":"%(asctime)s","lvl":"%(levelname)s","msg":"%(message)s"}')
log = logging.getLogger("selfheal")
SIM = core.Simulator()
MAX_ATTEMPTS = 3
RANK = {"viewer": 0, "operator": 1, "approver": 2, "admin": 3}

def load_tokens():
    raw = os.getenv("API_TOKENS")
    if not raw:
        if os.getenv("APP_ENV") == "production": raise RuntimeError("API_TOKENS must be set in production")
        raw = "dev-viewer:bob:viewer,dev-operator:olivia:operator,dev-approver:alice:approver,dev-admin:root:admin"
    return {t: dict(name=n, role=r) for t, n, r in (x.split(":") for x in raw.split(","))}
TOKENS = load_tokens()

def auth(min_role="viewer"):
    def dep(authorization: Optional[str] = Header(None)):
        u = TOKENS.get((authorization or "").removeprefix("Bearer ").strip())
        if not u: raise HTTPException(401, "Missing or invalid token")
        if RANK[u["role"]] < RANK[min_role]: raise HTTPException(403, f"Requires role '{min_role}' or higher")
        return u
    return dep

app = FastAPI(title="Self-Healing ERP Incident Response", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:5173").split(","), allow_methods=["*"], allow_headers=["*"])

@app.middleware("http")
async def timing(request: Request, call_next):
    t = time.perf_counter(); r = await call_next(request)
    log.info(f"{request.method} {request.url.path} {r.status_code} {(time.perf_counter()-t)*1000:.1f}ms"); return r

def seed(db: Session):
    if db.scalar(select(func.count(Runbook.id))): return
    for slug, title, kind, body, tags in core.RUNBOOKS: db.add(Runbook(slug=slug, title=title, kind=kind, body=body, tags=tags))
    db.commit()

@app.on_event("startup")
def startup():
    Base.metadata.create_all(engine)
    with SessionLocal() as db: seed(db)

def row(o): return {c.name: getattr(o, c.name) for c in o.__table__.columns}
def audit(db, incident_id, actor, event, detail=None):
    db.add(AuditEvent(incident_id=incident_id, actor=actor, event=event, detail=detail or {})); db.flush()
def get_inc(db, id):
    i = db.get(Incident, id)
    if not i: raise HTTPException(404, "Incident not found")
    return i
def logs_of(db, id):
    return [row(l) for l in db.scalars(select(LogRecord).where(LogRecord.incident_id == id).order_by(LogRecord.id))]
def latest(db, id, kind):
    return db.scalar(select(Analysis).where(Analysis.incident_id == id, Analysis.kind == kind).order_by(desc(Analysis.id)))
def kb_docs(db):
    rows = db.scalars(select(Runbook).order_by(Runbook.slug, Runbook.version)).all(); cur = {}
    for r in rows: cur[r.slug] = r
    return [dict(row(r)) for r in cur.values()]
def get_cfg(db):
    c = db.get(ProviderConfig, 1)
    if not c: c = ProviderConfig(id=1); db.add(c); db.commit()
    return c

# ---------- schemas ----------
class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=200); description: str = ""; service: str
    logs: str = ""; events: list[dict] = []; source: Literal["manual", "alert", "import"] = "manual"
class IncidentPatch(BaseModel):
    status: Optional[Literal["received", "investigating", "awaiting_approval", "resolved", "escalated"]] = None
    severity: Optional[int] = Field(None, ge=1, le=4); title: Optional[str] = None
class LogsIn(BaseModel): text: str = ""; events: list[dict] = []
class DecisionIn(BaseModel): decision: Literal["approve", "reject"]; note: str = ""
class DocIn(BaseModel):
    slug: str = Field(min_length=2, max_length=60); title: str; body: str
    kind: Literal["runbook", "document", "incident_record"] = "document"; tags: list[str] = []
class SettingsIn(BaseModel):
    ollama_url: str = "http://localhost:11434"; ollama_model: str = "llama3.1:8b"
    fallback: Literal["none", "openai", "anthropic", "gemini"] = "none"; fallback_enabled: bool = False
    fb_base_url: str = ""; fb_model: str = ""; api_key: Optional[str] = None; consent_costs: bool = False
class TestIn(BaseModel): provider: Literal["ollama", "openai", "anthropic", "gemini"] = "ollama"
class InjectIn(BaseModel): service: str; pattern: str

def ingest(db, inc, text, events):
    text = text + "\n" + "\n".join(json.dumps(e) for e in events)
    n = 0
    for l in core.parse_logs(text):
        db.add(LogRecord(incident_id=inc.id, ts=l["ts"], level=l["level"], service=l["service"], message=l["message"], fields=l["fields"],
                         pattern=core.match_pattern(l["message"]) if l["level"] in core.SIGNAL else None)); n += 1
    db.flush(); return n

# ---------- health ----------
@app.get("/api/v1/health")
def health(db: Session = Depends(get_db)):
    db.execute(select(1)); return dict(status="ok", db="up", version=app.version)

# ---------- incidents ----------
@app.post("/api/v1/incidents", status_code=201)
def create_incident(b: IncidentIn, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    if b.service not in core.SERVICES: raise HTTPException(422, f"Unknown service. Registered: {', '.join(core.SERVICES)}")
    n = db.scalar(select(func.count(Incident.id))) or 0
    inc = Incident(id=f"INC-{1001+n}", title=b.title, description=b.description, service=b.service, source=b.source, severity=4, severity_reason="")
    db.add(inc); db.flush(); count = ingest(db, inc, b.logs, b.events)
    inc.severity, inc.severity_reason = core.severity(inc.service, logs_of(db, inc.id))
    audit(db, inc.id, u["name"], "Incident received", dict(severity=inc.severity, rule=inc.severity_reason, source=b.source))
    if count: audit(db, inc.id, u["name"], "Logs collected", dict(records=count))
    db.commit(); return row(inc)

@app.get("/api/v1/incidents")
def list_incidents(status: Optional[str] = None, severity: Optional[int] = None, q: str = "", db: Session = Depends(get_db), u=Depends(auth())):
    s = select(Incident).order_by(desc(Incident.created_at), desc(Incident.id))
    if status: s = s.where(Incident.status == status)
    if severity: s = s.where(Incident.severity == severity)
    r = [row(i) for i in db.scalars(s)]
    return [i for i in r if q.lower() in (i["title"] + i["service"] + i["id"]).lower()]

@app.get("/api/v1/incidents/{id}")
def get_incident(id: str, db: Session = Depends(get_db), u=Depends(auth())): return row(get_inc(db, id))

@app.patch("/api/v1/incidents/{id}")
def patch_incident(id: str, b: IncidentPatch, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id); ch = b.model_dump(exclude_none=True)
    if ch.get("status") == "resolved": raise HTTPException(409, "Incidents become resolved only through verification (POST /verify)")
    for k, v in ch.items(): setattr(inc, k, v)
    audit(db, id, u["name"], "Incident updated", ch); db.commit(); return row(inc)

@app.post("/api/v1/incidents/{id}/logs")
def add_logs(id: str, b: LogsIn, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id); n = ingest(db, inc, b.text, b.events)
    old = inc.severity; inc.severity, inc.severity_reason = core.severity(inc.service, logs_of(db, id))
    audit(db, id, u["name"], "Logs collected", dict(records=n))
    if old != inc.severity: audit(db, id, "system", "Severity re-evaluated", dict(old=old, new=inc.severity, rule=inc.severity_reason))
    db.commit(); return dict(ingested=n, severity=inc.severity, severity_reason=inc.severity_reason)

@app.get("/api/v1/incidents/{id}/logs")
def get_logs(id: str, db: Session = Depends(get_db), u=Depends(auth())): get_inc(db, id); return logs_of(db, id)

# ---------- evidence + investigation ----------
@app.post("/api/v1/incidents/{id}/analyse")
def analyse(id: str, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id); logs = logs_of(db, id)
    for e in db.scalars(select(Evidence).where(Evidence.incident_id == id)): db.delete(e)
    docs = kb_docs(db)
    for pid, g in core.group_patterns(logs).items():
        db.add(Evidence(incident_id=id, kind="log_group", ref=pid, summary=f"{len(g['ids'])} record(s): {core.PAT[pid]['cause']}", data=dict(log_ids=g["ids"], first=g["first"], last=g["last"], services=sorted(g["services"]))))
        for d in core.kb_search(docs, " ".join(core.PAT[pid]["cause"].split()) + " " + inc.service, 2):
            db.add(Evidence(incident_id=id, kind="knowledge", ref=d["slug"], summary=f"{d['title']} (score {d['score']})", data=dict(slug=d["slug"], version=d["version"], kind=d["kind"])))
    audit(db, id, u["name"], "Evidence retrieved", dict(log_records=len(logs))); db.commit()
    return [row(e) for e in db.scalars(select(Evidence).where(Evidence.incident_id == id))]

@app.get("/api/v1/incidents/{id}/evidence")
def evidence(id: str, db: Session = Depends(get_db), u=Depends(auth())):
    get_inc(db, id); return [row(e) for e in db.scalars(select(Evidence).where(Evidence.incident_id == id))]

@app.post("/api/v1/incidents/{id}/classify")
def classify(id: str, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id); c = core.classify(inc.description, logs_of(db, id), inc.service)
    inc.category = c.category
    if inc.status == "received": inc.status = "investigating"
    db.add(Analysis(incident_id=id, kind="classification", data=c.model_dump(), provider="deterministic"))
    audit(db, id, u["name"], "Classification completed", dict(category=c.category)); db.commit(); return c.model_dump()

def grounded(text, valid_ids):
    """Reject LLM text that cites no evidence or cites records that do not exist."""
    cited = {int(x) for x in re.findall(r"\[L(\d+)\]", text or "")}
    return bool(cited) and cited <= set(valid_ids)

@app.post("/api/v1/incidents/{id}/root-cause")
def root_cause(id: str, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id); logs = logs_of(db, id)
    r = core.rca(logs, {d["slug"] for d in kb_docs(db)}); out = r.model_dump(); out["summary"] = core.summary(r); provider = "deterministic"; failures = []
    if r.causes and not r.insufficient_evidence:
        ev = [l for l in logs if l["id"] in r.causes[0].evidence_ids][:6]
        prompt = ("Using ONLY the evidence below, write a 3-sentence diagnosis. Cite log records like [L12]. Do not mention anything not in the evidence.\n"
                  f"Cause: {r.causes[0].cause}\n" + "\n".join(f"[L{l['id']}] {l['service']} {l['message']}" for l in ev))
        res = prov.generate(get_cfg(db), db.scalar(select(Credential).where(Credential.provider == get_cfg(db).fallback)), prompt); failures = res["failures"]
        if res["text"] and grounded(res["text"], [l["id"] for l in logs]): out["narrative"] = res["text"]; provider = res["provider"]
        elif res["text"]: failures.append(dict(provider=res["provider"], error="Discarded: output was not grounded in stored evidence"))
    out.setdefault("narrative", out["summary"]); out["provider"] = provider; out["provider_failures"] = failures
    db.add(Analysis(incident_id=id, kind="rca", data=out, provider=provider))
    audit(db, id, u["name"], "Root cause analysis completed", dict(provider=provider, insufficient=r.insufficient_evidence, top=(r.causes[0].cause if r.causes else None), provider_failures=failures))
    db.commit(); return out

@app.get("/api/v1/incidents/{id}/analysis")
def analysis(id: str, db: Session = Depends(get_db), u=Depends(auth())):
    get_inc(db, id); c, r = latest(db, id, "classification"), latest(db, id, "rca")
    return dict(classification=c.data if c else None, root_cause=r.data if r else None)

# ---------- knowledge ----------
@app.post("/api/v1/knowledge/documents", status_code=201)
def add_doc(b: DocIn, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    v = (db.scalar(select(func.max(Runbook.version)).where(Runbook.slug == b.slug)) or 0) + 1
    d = Runbook(slug=b.slug, title=b.title, kind=b.kind, body=b.body, tags=b.tags, version=v); db.add(d)
    audit(db, None, u["name"], "Knowledge document saved", dict(slug=b.slug, version=v)); db.commit(); return row(d)
@app.get("/api/v1/knowledge/search")
def search(q: str, k: int = 5, db: Session = Depends(get_db), u=Depends(auth())): return core.kb_search(kb_docs(db), q, k)
@app.get("/api/v1/runbooks")
def runbooks(db: Session = Depends(get_db), u=Depends(auth())): return [d for d in kb_docs(db) if d["kind"] == "runbook"]
@app.get("/api/v1/services")
def services(u=Depends(auth())): return [dict(name=s, depends_on=d, health=SIM.health(s)) for s, d in core.SERVICES.items()]

# ---------- remediation ----------
@app.post("/api/v1/incidents/{id}/remediation-plan")
def remediation_plan(id: str, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id); a = latest(db, id, "rca")
    if not a: raise HTTPException(409, "Run root-cause analysis before planning remediation")
    recs = core.plan(core.RCAResult(**{k: a.data[k] for k in ("causes", "insufficient_evidence", "methodology", "investigation_steps")}), inc.service, id)
    for r in recs:
        if core.classify_action(r["action"]) == "prohibited": continue
        if not db.scalar(select(Remediation).where(Remediation.idempotency_key == r["idempotency_key"])):
            db.add(Remediation(incident_id=id, action=r["action"], service=inc.service, risk_class=r["risk_class"], risk=r["risk"], plan=r, idempotency_key=r["idempotency_key"]))
    audit(db, id, u["name"], "Remediation plan created", dict(actions=[r["action"] for r in recs])); db.commit()
    return remediation_list(id, db, u)

def _rem_out(db, r):
    ap = db.scalar(select(Approval).where(Approval.remediation_id == r.id).order_by(desc(Approval.id)))
    return dict(row(r), approval=row(ap) if ap else None)
@app.get("/api/v1/incidents/{id}/remediation")
def remediation_list(id: str, db: Session = Depends(get_db), u=Depends(auth())):
    get_inc(db, id); return [_rem_out(db, r) for r in db.scalars(select(Remediation).where(Remediation.incident_id == id).order_by(Remediation.id))]

def run_rem(db, rem, actor):
    if rem.service not in core.SERVICES: rem.status, rem.result = "failed", dict(error="precondition: service not registered"); return
    last = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try: before, after = SIM.apply(rem.action, rem.service); break
        except core.TransientError as e:
            last = str(e); audit(db, rem.incident_id, "executor", "Remediation retry", dict(action=rem.action, attempt=attempt, error=last))
    else:
        rem.status, rem.result = "failed", dict(error=last, attempts=MAX_ATTEMPTS)
        audit(db, rem.incident_id, "executor", "Remediation failed", dict(action=rem.action, error=last)); return
    rem.before, rem.after, rem.status, rem.executed_at, rem.result = before, after, "executed", now(), dict(attempts=attempt, executed_by=actor)
    if rem.action == "escalate": get_inc(db, rem.incident_id).status = "escalated"
    audit(db, rem.incident_id, "executor", "Remediation executed", dict(action=rem.action, attempts=attempt, before=before, after=after))

@app.post("/api/v1/remediation/{id}/execute")
def execute(id: int, response: Response, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    rem = db.get(Remediation, id)
    if not rem: raise HTTPException(404, "Remediation not found")
    cls = core.classify_action(rem.action)
    if cls == "prohibited": raise HTTPException(403, "Prohibited or unsupported action")
    if rem.status == "executed": return dict(_rem_out(db, rem), idempotent=True)   # no duplicate execution
    if cls == "sensitive":
        ap = db.scalar(select(Approval).where(Approval.remediation_id == id).order_by(desc(Approval.id)))
        if ap is None or ap.status == "rejected" and rem.status != "rejected":
            ap = Approval(remediation_id=id, incident_id=rem.incident_id, requested_by=u["name"]); db.add(ap)
            rem.status = "awaiting_approval"; get_inc(db, rem.incident_id).status = "awaiting_approval"
            audit(db, rem.incident_id, u["name"], "Approval requested", dict(action=rem.action, risk=rem.risk)); db.commit(); response.status_code = 202
            return dict(_rem_out(db, rem), message="Waiting for human approval")
        if ap.status == "pending": response.status_code = 202; return dict(_rem_out(db, rem), message="Waiting for human approval")
        if ap.status == "rejected": raise HTTPException(409, "Approval was rejected")
    run_rem(db, rem, u["name"]); db.commit(); return _rem_out(db, rem)

@app.post("/api/v1/remediation/{id}/rollback")
def rollback(id: int, db: Session = Depends(get_db), u=Depends(auth("approver"))):
    rem = db.get(Remediation, id)
    if not rem: raise HTTPException(404, "Remediation not found")
    if rem.status != "executed" or not core.ACTIONS[rem.action]["rollback"]: raise HTTPException(409, "Only executed actions with rollback support can be rolled back")
    SIM.restore(rem.service, rem.before); rem.status = "rolled_back"
    audit(db, rem.incident_id, u["name"], "Remediation rolled back", dict(action=rem.action, restored=rem.before)); db.commit(); return _rem_out(db, rem)

# ---------- approvals ----------
@app.get("/api/v1/approvals/pending")
def pending(db: Session = Depends(get_db), u=Depends(auth())):
    return [dict(row(a), remediation=row(db.get(Remediation, a.remediation_id))) for a in db.scalars(select(Approval).where(Approval.status == "pending"))]
@app.get("/api/v1/approvals")
def approvals_all(db: Session = Depends(get_db), u=Depends(auth())): return [row(a) for a in db.scalars(select(Approval).order_by(desc(Approval.id)))]

@app.post("/api/v1/approvals/{id}/decision")
def decide(id: int, b: DecisionIn, db: Session = Depends(get_db), u=Depends(auth("approver"))):
    ap = db.get(Approval, id)
    if not ap: raise HTTPException(404, "Approval not found")
    if ap.status != "pending": raise HTTPException(409, f"Already {ap.status}")
    if ap.requested_by == u["name"]: raise HTTPException(403, "Separation of duties: you cannot decide your own request")
    rem = db.get(Remediation, ap.remediation_id)
    ap.status = "approved" if b.decision == "approve" else "rejected"; ap.decided_by, ap.decided_at, ap.note = u["name"], now(), b.note
    audit(db, ap.incident_id, u["name"], f"Approval {ap.status}", dict(action=rem.action, note=b.note))
    if b.decision == "approve": run_rem(db, rem, u["name"])      # resume the paused workflow
    else: rem.status = "rejected"
    db.commit(); return dict(approval=row(ap), remediation=row(rem))

# ---------- verification ----------
@app.post("/api/v1/incidents/{id}/verify")
def verify(id: str, db: Session = Depends(get_db), u=Depends(auth("operator"))):
    inc = get_inc(db, id)
    rem = db.scalar(select(Remediation).where(Remediation.incident_id == id, Remediation.status == "executed", Remediation.action != "request_diagnostics").order_by(desc(Remediation.id)))
    if not rem:
        v = Verification(incident_id=id, result="awaiting_investigation", summary="No executed remediation to verify; further investigation is needed.")
    else:
        after = SIM.health(inc.service); res = core.verify_result(rem.before, after)
        v = Verification(incident_id=id, remediation_id=rem.id, result=res, before=rem.before, after=after,
                         summary=f"{res.replace('_', ' ')}: error rate {rem.before['error_rate']:.1%} -> {after['error_rate']:.1%}, latency {rem.before['latency_ms']}ms -> {after['latency_ms']}ms")
        if res == "resolved": inc.status, inc.resolved_at = "resolved", now()
        elif res == "verification_failed": inc.status = "escalated"
        else: inc.status = "investigating"
    db.add(v); audit(db, id, u["name"], "Recovery verified", dict(result=v.result, summary=v.summary)); db.commit(); return row(v)
@app.get("/api/v1/incidents/{id}/recovery")
def recovery(id: str, db: Session = Depends(get_db), u=Depends(auth())):
    get_inc(db, id); return [row(v) for v in db.scalars(select(Verification).where(Verification.incident_id == id).order_by(desc(Verification.id)))]

# ---------- audit, stats, reports ----------
@app.get("/api/v1/incidents/{id}/audit")
def inc_audit(id: str, db: Session = Depends(get_db), u=Depends(auth())):
    get_inc(db, id); return [row(a) for a in db.scalars(select(AuditEvent).where(AuditEvent.incident_id == id).order_by(AuditEvent.id))]
@app.get("/api/v1/audit")
def all_audit(limit: int = 200, db: Session = Depends(get_db), u=Depends(auth())):
    return [row(a) for a in db.scalars(select(AuditEvent).order_by(desc(AuditEvent.id)).limit(limit))]

@app.get("/api/v1/stats")
def stats(db: Session = Depends(get_db), u=Depends(auth())):
    inc = list(db.scalars(select(Incident))); ver = list(db.scalars(select(Verification)))
    done = [(i.resolved_at - i.created_at).total_seconds() for i in inc if i.resolved_at]
    vv = [v for v in ver if v.result != "awaiting_investigation"]
    return dict(total=len(inc), open=sum(i.status != "resolved" for i in inc), critical=sum(i.severity == 1 and i.status != "resolved" for i in inc),
                resolved=sum(i.status == "resolved" for i in inc), pending_approvals=db.scalar(select(func.count(Approval.id)).where(Approval.status == "pending")),
                recovery_success_rate=(round(sum(v.result == "resolved" for v in vv) / len(vv), 3) if vv else None),
                avg_resolution_seconds=(round(sum(done) / len(done), 1) if done else None))

@app.get("/api/v1/incidents/{id}/report")
def report(id: str, format: Literal["json", "csv", "pdf"] = "json", db: Session = Depends(get_db), u=Depends(auth())):
    inc = get_inc(db, id); events = inc_audit(id, db, u)
    if format == "csv":
        s = io.StringIO(); w = csv.writer(s); w.writerow(["time", "actor", "event", "detail"])
        for e in events: w.writerow([e["ts"], e["actor"], e["event"], json.dumps(e["detail"])])
        return Response(s.getvalue(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename={id}.csv"})
    if format == "pdf":
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
        from reportlab.lib.styles import getSampleStyleSheet
        st = getSampleStyleSheet(); buf = io.BytesIO(); doc = SimpleDocTemplate(buf, pagesize=A4)
        rca_ = latest(db, id, "rca"); rec = recovery(id, db, u)
        parts = [Paragraph(f"Incident report {inc.id}: {inc.title}", st["Title"]), Paragraph(f"Service: {inc.service} | SEV-{inc.severity} | Status: {inc.status}", st["Normal"]),
                 Paragraph(f"Severity rule: {inc.severity_reason}", st["Normal"]), Spacer(1, 12),
                 Paragraph("Diagnosis: " + (rca_.data["summary"] if rca_ else "not run"), st["Normal"]),
                 Paragraph("Recovery: " + (rec[0]["summary"] if rec else "not verified"), st["Normal"]), Spacer(1, 12), Paragraph("Audit trail", st["Heading2"])]
        parts += [Paragraph(f"{e['ts']:%Y-%m-%d %H:%M:%S} {e['actor']}: {e['event']}", st["Normal"]) for e in events]
        doc.build(parts); return Response(buf.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename={id}.pdf"})
    return dict(incident=row(inc), logs=logs_of(db, id), evidence=evidence(id, db, u), analysis=analysis(id, db, u), remediation=remediation_list(id, db, u),
                recovery=recovery(id, db, u), audit=events)

# ---------- simulator ----------
@app.get("/api/v1/simulator/state")
def sim_state(u=Depends(auth())): return SIM.svc
@app.post("/api/v1/simulator/inject")
def sim_inject(b: InjectIn, u=Depends(auth("admin"))):
    if b.pattern not in core.PAT: raise HTTPException(422, "Unknown fault pattern")
    try: SIM.inject(b.service, b.pattern)
    except KeyError: raise HTTPException(422, "Unknown service")
    return SIM.svc[b.service]
@app.post("/api/v1/simulator/transient/{n}")
def sim_transient(n: int, u=Depends(auth("admin"))): SIM.transient_failures = n; return dict(transient_failures=n)
@app.post("/api/v1/simulator/reset")
def sim_reset(u=Depends(auth("admin"))): SIM.reset(); return dict(ok=True)

# ---------- AI providers ----------
def _settings_out(db):
    c = get_cfg(db); creds = [dict(id=x.id, provider=x.provider, masked=x.masked, created_at=x.created_at) for x in db.scalars(select(Credential))]
    return dict(row(c), credentials=creds, fallback_status=("active" if c.fallback_enabled and any(x["provider"] == c.fallback for x in creds) else "off"),
                cost_warning="Fallback providers bill your own account. Nothing is sent to them unless you enable the fallback.")
@app.get("/api/v1/ai/providers")
def providers_list(u=Depends(auth())): return prov.SUPPORTED
@app.get("/api/v1/ai/settings")
def ai_settings(db: Session = Depends(get_db), u=Depends(auth("admin"))): return _settings_out(db)

@app.post("/api/v1/ai/settings")
def save_settings(b: SettingsIn, db: Session = Depends(get_db), u=Depends(auth("admin"))):
    c = get_cfg(db)
    if b.api_key and b.fallback == "none": raise HTTPException(422, "Choose a fallback provider before saving a key")
    has_key = bool(b.api_key) or bool(db.scalar(select(Credential).where(Credential.provider == b.fallback)))
    if b.fallback_enabled and (b.fallback == "none" or not has_key): raise HTTPException(422, "Fallback needs a provider and a saved key")
    if b.fallback_enabled and not b.consent_costs: raise HTTPException(422, "Confirm that you understand third-party provider costs (consent_costs=true)")
    if b.api_key:
        old = db.scalar(select(Credential).where(Credential.provider == b.fallback))
        if old: db.delete(old)
        db.flush(); db.add(Credential(provider=b.fallback, enc_key=prov.encrypt(b.api_key), masked=prov.mask(b.api_key)))
    for k in ("ollama_url", "ollama_model", "fallback", "fallback_enabled", "fb_base_url", "fb_model"): setattr(c, k, getattr(b, k))
    audit(db, None, u["name"], "AI provider settings saved", dict(fallback=b.fallback, enabled=b.fallback_enabled, key_updated=bool(b.api_key))); db.commit()
    return _settings_out(db)

@app.post("/api/v1/ai/providers/test")
def test_provider(b: TestIn, db: Session = Depends(get_db), u=Depends(auth("admin"))):
    c = get_cfg(db); secret = ""
    try:
        if b.provider == "ollama": detail = prov.Ollama(c.ollama_url, c.ollama_model).test()
        else:
            cred = db.scalar(select(Credential).where(Credential.provider == b.provider))
            if not cred: raise prov.ProviderError("No key saved for this provider")
            secret = prov.decrypt(cred.enc_key); detail = prov.ADAPTERS[b.provider](c.fb_base_url, secret, c.fb_model).test()
        ok = True
    except prov.ProviderError as e: ok, detail = False, str(e).replace(secret, "[redacted]") if secret else str(e)
    c.last_tested, c.status = now(), ("Connected" if ok else f"Failed: {detail}")[:200]; db.commit()
    return dict(ok=ok, detail=detail, tested_at=c.last_tested)

@app.delete("/api/v1/ai/credentials/{id}", status_code=204)
def delete_cred(id: int, db: Session = Depends(get_db), u=Depends(auth("admin"))):
    x = db.get(Credential, id)
    if not x: raise HTTPException(404, "Credential not found")
    c = get_cfg(db)
    if c.fallback == x.provider: c.fallback_enabled = False
    db.delete(x); audit(db, None, u["name"], "AI credential deleted", dict(provider=x.provider)); db.commit()
