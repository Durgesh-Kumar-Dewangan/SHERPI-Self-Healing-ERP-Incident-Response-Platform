"""Deterministic incident engine: parsing, severity rules, classification, RCA, planning, ERP simulator.
No network, no LLM. Everything the AI layer says must be grounded in what this module extracted."""
from __future__ import annotations
import re, json
from pydantic import BaseModel

SERVICES = {"purchase-order": ["database", "auth"], "payment": ["database", "erp-integration"],
            "inventory": ["database", "erp-integration"], "auth": ["database"], "database": [],
            "notification": [], "erp-integration": []}
REVENUE = {"purchase-order", "payment"}
SIGNAL = {"WARN", "ERROR", "CRITICAL"}

# order matters: specific patterns first, generic api_timeout last
PATTERNS = [
 dict(id="db_pool", rx=r"connection pool|QueuePool|too many connections|max_connections", category="Database", cause="Database connection pool exhaustion", runbook="RB-DB-007", actions=["refresh_pool"]),
 dict(id="db_down", rx=r"could not connect to server|database is unavailable|connection refused.*5432", category="Database", cause="Database service unreachable", runbook="RB-DB-001", actions=["restart_service"]),
 dict(id="constraint", rx=r"duplicate key|unique constraint|violates .*constraint|IntegrityError", category="Database", cause="Constraint violation / duplicate transaction", runbook="RB-DB-011", actions=["reprocess_transaction"]),
 dict(id="memory", rx=r"OutOfMemory|MemoryError|OOMKilled|memory usage|cpu (usage|at|load)", category="Infrastructure", cause="Memory or CPU exhaustion", runbook="RB-INF-009", actions=["restart_service"]),
 dict(id="config", rx=r"invalid config|missing required (env|config|setting)|ConfigError|unknown configuration key", category="Configuration", cause="Invalid configuration", runbook="RB-CFG-005", actions=["restore_config"]),
 dict(id="auth", rx=r"\b401\b|invalid token|token expired|authentication failed|jwt|unauthorized", category="Authentication", cause="Authentication / token failure", runbook="RB-AUTH-003", actions=["restore_config"]),
 dict(id="payment", rx=r"payment (gateway|processor|provider)|charge failed|card processor", category="Integration", cause="Payment provider failure", runbook="RB-PAY-004", actions=["retry_failed_requests"]),
 dict(id="erp_integ", rx=r"erp (sync|integration)|sync failed|inventory sync|upstream .{0,40}unavailable", category="Integration", cause="ERP integration / sync failure", runbook="RB-INT-006", actions=["retry_failed_requests"]),
 dict(id="network", rx=r"\bdns\b|network is unreachable|connection reset|no route to host", category="Network", cause="Network connectivity failure", runbook="RB-NET-002", actions=["escalate"]),
 dict(id="api_timeout", rx=r"timed out|timeout|deadline exceeded|\b504\b", category="API", cause="Upstream API timeout", runbook="RB-API-012", actions=["retry_failed_requests"]),
]
for p in PATTERNS: p["rx"] = re.compile(p["rx"], re.I)
PAT = {p["id"]: p for p in PATTERNS}
PIDX = {p["id"]: i for i, p in enumerate(PATTERNS)}

ACTIONS = {
 "request_diagnostics": dict(cls="readonly", risk="low", fixes=[], rollback=False, expected="Extra diagnostics and a health snapshot are collected", pre=["Service is registered"], side="None (read-only)", verify="Review collected diagnostics", rollback_plan="Not required"),
 "retry_failed_requests": dict(cls="low", risk="low", fixes=["api_timeout", "payment", "erp_integ"], rollback=False, expected="Failed idempotent requests succeed on replay", pre=["Service is registered", "Failed requests are idempotent"], side="Duplicate processing if downstream is not idempotent", verify="Error rate below 2% on recheck", rollback_plan="Not required (replay only)"),
 "reprocess_transaction": dict(cls="low", risk="low", fixes=["constraint"], rollback=False, expected="Duplicate or failed transaction is reconciled", pre=["Service is registered"], side="May re-emit downstream events", verify="No constraint errors on recheck", rollback_plan="Not required"),
 "escalate": dict(cls="low", risk="low", fixes=[], rollback=False, expected="On-call engineer is notified and the incident is marked escalated", pre=["Service is registered"], side="Pages a human", verify="Incident status is escalated", rollback_plan="Not required"),
 "refresh_pool": dict(cls="sensitive", risk="medium", fixes=["db_pool"], rollback=True, expected="Connection pool is drained and recreated", pre=["Service is registered", "Approval granted"], side="Active DB sessions drop for about 2 seconds", verify="Pool usage and error rate drop on recheck", rollback_plan="Restore previous pool state snapshot"),
 "restart_service": dict(cls="sensitive", risk="high", fixes=["db_down", "memory"], rollback=True, expected="Service restarts cleanly with fresh resources", pre=["Service is registered", "Approval granted"], side="Brief downtime; in-flight requests fail", verify="Health check passes and error rate drops", rollback_plan="Restore previous service state snapshot"),
 "restore_config": dict(cls="sensitive", risk="high", fixes=["config", "auth"], rollback=True, expected="Last known good configuration is restored", pre=["Service is registered", "Approval granted"], side="Sessions or tokens may be re-issued", verify="No config/auth errors; error rate drops", rollback_plan="Re-apply previous configuration snapshot"),
}
PROHIBITED = {"drop_database", "delete_logs", "run_shell", "truncate_table", "disable_auth"}

def classify_action(name: str) -> str:
    if name in PROHIBITED or name not in ACTIONS: return "prohibited"
    return ACTIONS[name]["cls"]

# ---------- parsing ----------
LOG_RE = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d\S*)\s+(?P<level>DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL)\s+\[?(?P<service>[\w.-]+)\]?\s+(?P<msg>.*)$")
def _lvl(x): x = str(x).upper(); return "WARN" if x == "WARNING" else x

def parse_logs(text: str) -> list[dict]:
    out = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip(): continue
        if line.lstrip().startswith("{"):
            try:
                d = json.loads(line)
                out.append(dict(ts=str(d.get("ts") or d.get("timestamp") or ""), level=_lvl(d.get("level", "INFO")),
                                service=str(d.get("service", "unknown")), message=str(d.get("message") or d.get("msg") or ""),
                                fields={k: v for k, v in d.items() if k not in ("ts", "timestamp", "level", "service", "message", "msg")}))
                continue
            except json.JSONDecodeError: pass
        m = LOG_RE.match(line)
        if m: out.append(dict(ts=m["ts"], level=_lvl(m["level"]), service=m["service"], message=m["msg"], fields={}))
        elif out and (line[0] in " \t" or line.startswith("Traceback")):
            out[-1]["fields"].setdefault("stack", []).append(line.strip())
        else: out.append(dict(ts="", level="INFO", service="unknown", message=line.strip(), fields={}))
    return out

def match_pattern(msg: str):
    for p in PATTERNS:
        if p["rx"].search(msg): return p["id"]
    return None

def group_patterns(logs: list[dict]) -> dict:
    g = {}
    for l in logs:
        if l["level"] in SIGNAL and l.get("pattern"):
            e = g.setdefault(l["pattern"], dict(ids=[], first=l["ts"], last=l["ts"], services=set()))
            e["ids"].append(l["id"]); e["last"] = l["ts"]; e["services"].add(l["service"])
    return g

def severity(service: str, logs: list[dict]):
    errs = sum(1 for l in logs if l["level"] in ("ERROR", "CRITICAL"))
    if service in REVENUE and errs >= 3: return 1, f"S1-a: revenue-path service '{service}' has {errs} error log records (threshold 3)"
    if service in REVENUE and errs >= 1: return 2, f"S2-a: revenue-path service '{service}' has {errs} error log record(s)"
    if errs >= 5: return 2, f"S2-b: {errs} error log records on '{service}' (threshold 5)"
    if errs >= 1: return 3, f"S3-a: {errs} error log record(s) on non-revenue service '{service}'"
    return 4, "S4-a: no error evidence attached yet; default severity until logs are analysed"

# ---------- structured outputs ----------
class Fact(BaseModel): statement: str; evidence_ids: list[int]
class Hypothesis(BaseModel): statement: str; confidence: float
class Classification(BaseModel):
    category: str; affected_services: list[str]; facts: list[Fact]; hypotheses: list[Hypothesis]
    missing_evidence: list[str]; next_steps: list[str]
class Cause(BaseModel):
    pattern: str; cause: str; category: str; confidence: float; evidence_ids: list[int]
    runbook: str; affected_services: list[str]; next_actions: list[str]
class RCAResult(BaseModel):
    causes: list[Cause]; insufficient_evidence: bool; methodology: str; investigation_steps: list[str]

METHOD = ("confidence = min(0.95, 0.5*share + 0.25*recurrence + 0.2*runbook_match); share = matching signal logs / all "
          "WARN+ERROR+CRITICAL logs; recurrence = min(matches/5, 1); runbook_match = 1 if a runbook exists. "
          "Causes below 0.4 are reported as insufficient evidence.")

def classify(description: str, logs: list[dict], service: str) -> Classification:
    groups = group_patterns(logs); total = sum(1 for l in logs if l["level"] in SIGNAL)
    ranked = sorted(groups.items(), key=lambda kv: (-len(kv[1]["ids"]), PIDX[kv[0]]))
    facts = [Fact(statement=f"{len(g['ids'])} log record(s) match '{PAT[pid]['cause']}' between {g['first'] or '?'} and {g['last'] or '?'}", evidence_ids=g["ids"]) for pid, g in ranked]
    services = sorted({l["service"] for l in logs if l["level"] in SIGNAL and l["service"] != "unknown"} | {service})
    hyps, missing, steps = [], [], []
    if ranked:
        top = ranked[0][0]; category = PAT[top]["category"]
        hyps.append(Hypothesis(statement=f"Failure category is likely {category}", confidence=round(len(ranked[0][1]["ids"]) / max(total, 1), 2)))
    elif (pid := match_pattern(description)):
        category = PAT[pid]["category"]; hyps.append(Hypothesis(statement=f"Category {category} inferred from the description only", confidence=0.3))
    else: category = "Unknown"
    if not logs: missing.append("No log evidence attached"); steps.append("Import application logs for the affected service")
    else:
        if not ranked: missing.append("No recognised error pattern in logs"); steps.append("Run request_diagnostics to collect more logs")
        if not any(l["fields"].get("stack") for l in logs if l["level"] in ("ERROR", "CRITICAL")): missing.append("No stack traces in error logs")
    if SERVICES.get(service): steps.append("Check health of dependencies: " + ", ".join(SERVICES[service]))
    return Classification(category=category, affected_services=services, facts=facts, hypotheses=hyps, missing_evidence=missing, next_steps=steps)

def rca(logs: list[dict], runbook_slugs: set[str]) -> RCAResult:
    groups = group_patterns(logs); total = max(sum(1 for l in logs if l["level"] in SIGNAL), 1); causes = []
    for pid, g in groups.items():
        n = len(g["ids"]); p = PAT[pid]
        conf = round(min(0.95, 0.5 * (n / total) + 0.25 * min(n / 5, 1) + 0.2 * (p["runbook"] in runbook_slugs)), 2)
        causes.append(Cause(pattern=pid, cause=p["cause"], category=p["category"], confidence=conf, evidence_ids=g["ids"], runbook=p["runbook"],
                            affected_services=sorted(g["services"]), next_actions=p["actions"]))
    causes.sort(key=lambda c: (-c.confidence, PIDX[c.pattern]))
    insufficient = not causes or causes[0].confidence < 0.4
    steps = ["Collect additional diagnostic logs (request_diagnostics)", "Review recent deploys and configuration changes"] if insufficient else \
            [f"Follow runbook {causes[0].runbook}", "Verify dependency health before and after remediation"]
    return RCAResult(causes=causes, insufficient_evidence=insufficient, methodology=METHOD, investigation_steps=steps)

def summary(r: RCAResult) -> str:
    if r.insufficient_evidence: return "Insufficient evidence for a confident diagnosis; further investigation is needed."
    c = r.causes[0]; ids = ", ".join(f"L{i}" for i in c.evidence_ids[:6])
    return f"Most likely cause: {c.cause} (confidence {c.confidence}), supported by log records {ids}. Runbook: {c.runbook}."

def plan(r: RCAResult, service: str, incident_id: str) -> list[dict]:
    names, why = [], {}
    for c in r.causes[:2]:
        if c.confidence >= (0.4 if not names else 0.6):
            for a in c.next_actions:
                if a not in why: names.append(a); why[a] = (f"Addresses '{c.cause}' (confidence {c.confidence})", c.evidence_ids)
    if r.insufficient_evidence or (r.causes and r.causes[0].confidence < 0.6):
        if "request_diagnostics" not in why: names.append("request_diagnostics"); why["request_diagnostics"] = ("Evidence is weak; collect more before acting", [])
    out = []
    for a in names:
        m = ACTIONS[a]
        out.append(dict(action=a, service=service, reason=why[a][0], evidence_ids=why[a][1], expected=m["expected"], risk=m["risk"], risk_class=m["cls"],
                        preconditions=m["pre"], side_effects=m["side"], verification=m["verify"], rollback=m["rollback_plan"], rollback_supported=m["rollback"],
                        idempotency_key=f"{incident_id}:{a}:{service}"))
    return out

# ---------- ERP simulator ----------
class TransientError(Exception): pass

class Simulator:
    def __init__(self): self.reset()
    def reset(self):
        self.svc = {s: dict(healthy=True, error_rate=0.002, latency_ms=120, fault=None, pool_conns=40) for s in SERVICES}
        self.transient_failures = 0
    def inject(self, service, pattern):
        if service not in SERVICES: raise KeyError(service)
        self.svc[service].update(healthy=False, error_rate=0.31, latency_ms=3200, fault=pattern)
        if pattern == "db_pool": self.svc["database"]["pool_conns"] = 198
        for d, deps in SERVICES.items():
            if service in deps and self.svc[d]["fault"] is None: self.svc[d].update(healthy=False, error_rate=0.12, latency_ms=900, fault="dependency")
    def _heal(self, service):
        s = self.svc[service]
        if s["fault"] == "db_pool": self.svc["database"]["pool_conns"] = 41
        s.update(healthy=True, error_rate=0.004, latency_ms=130, fault=None)
        for d, deps in SERVICES.items():
            if self.svc[d]["fault"] == "dependency" and all(self.svc[x]["healthy"] for x in deps): self.svc[d].update(healthy=True, error_rate=0.004, latency_ms=130, fault=None)
    def health(self, service): return dict(self.svc[service])
    def apply(self, action, service):
        if action not in ACTIONS: raise ValueError("unregistered action")
        if self.transient_failures > 0:
            self.transient_failures -= 1; raise TransientError("simulated timeout contacting service")
        before = dict(self.svc[service])
        if before["fault"] in ACTIONS[action]["fixes"]: self._heal(service)
        return before, dict(self.svc[service])
    def restore(self, service, state): self.svc[service] = dict(state)

def verify_result(before: dict, after: dict) -> str:
    if after["healthy"] and after["error_rate"] < 0.02: return "resolved"
    if after["error_rate"] < before["error_rate"] * 0.8 or (not before["healthy"] and after["healthy"]): return "partially_resolved"
    return "verification_failed"

# ---------- knowledge ----------
RUNBOOKS = [
 ("RB-DB-007", "Connection pool exhaustion", "runbook", "Check active connections vs max. Refresh the pool (approval required). After recovery, review pool size and slow queries.", ["database", "pool", "connections"]),
 ("RB-DB-001", "Database unreachable", "runbook", "Confirm the database host is reachable on port 5432, check disk and memory, restart the database service with approval.", ["database", "down", "refused"]),
 ("RB-DB-011", "Duplicate transactions and constraint violations", "runbook", "Identify the duplicated key, confirm idempotency keys are used, reprocess the failed transaction once.", ["duplicate", "constraint", "transaction"]),
 ("RB-INF-009", "Memory and CPU exhaustion", "runbook", "Inspect memory and CPU graphs, look for leaks after a deploy, restart the service with approval.", ["memory", "cpu", "oom"]),
 ("RB-CFG-005", "Invalid configuration", "runbook", "Diff the running configuration against the last known good version and restore it if the change is unsafe.", ["config", "settings", "rollback"]),
 ("RB-AUTH-003", "Authentication and token failures", "runbook", "Verify clock skew and signing keys. Restore the previous auth configuration if tokens are rejected.", ["auth", "token", "401"]),
 ("RB-PAY-004", "Payment provider failures", "runbook", "Check provider status, retry idempotent charges, escalate if declines persist.", ["payment", "gateway", "charge"]),
 ("RB-INT-006", "ERP integration and sync failures", "runbook", "Check the sync queue and schema versions. Retry failed batches once they are confirmed idempotent.", ["erp", "sync", "inventory"]),
 ("RB-NET-002", "Network connectivity", "runbook", "Check DNS, routes and firewalls. There is no automatic fix: escalate to the network team.", ["network", "dns", "route"]),
 ("RB-API-012", "API timeout triage", "runbook", "Inspect upstream latency, retry idempotent calls, escalate if timeouts persist.", ["api", "timeout", "latency"]),
 ("HIST-2031", "Resolved: PO service pool exhaustion after month-end load", "incident_record", "Pool refreshed, max size raised after review. Error rate fell from 31% to under 1%.", ["database", "pool", "purchase-order"]),
]
def _tok(s): return re.findall(r"[a-z0-9]+", s.lower())
def kb_search(docs, q: str, k: int = 5):
    qt = set(_tok(q)); scored = []
    for d in docs:
        words = _tok(d["title"]) * 3 + _tok(d["body"]) + _tok(" ".join(d["tags"])) * 2
        hit = sum(words.count(t) for t in qt)
        if hit: scored.append((round(hit / (len(words) ** 0.5), 3), d))
    return [dict(d, score=s) for s, d in sorted(scored, key=lambda x: -x[0])[:k]]
