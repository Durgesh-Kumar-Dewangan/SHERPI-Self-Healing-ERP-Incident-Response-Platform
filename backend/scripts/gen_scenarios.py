"""Regenerate data/scenarios.json (60 labelled synthetic incidents). Deterministic: python scripts/gen_scenarios.py"""
import json, random, pathlib
R = random.Random(7)
T = {  # pattern -> (message templates, candidate services)
 "db_pool": (["psycopg2.OperationalError: connection pool exhausted (max={n})", "QueuePool limit of size {n} overflow 10 reached", "FATAL: too many connections for role erp_app"], ["purchase-order", "inventory", "payment"]),
 "db_down": (["could not connect to server: Connection refused (host=db-primary port=5432)", "database is unavailable, retrying in {n}s"], ["purchase-order", "auth", "payment"]),
 "constraint": (['IntegrityError: duplicate key value violates unique constraint "po_number_key"', "unique constraint violation on purchase_orders.po_number (PO-{n})"], ["purchase-order", "inventory", "payment"]),
 "memory": (["java.lang.OutOfMemoryError: Java heap space", "container OOMKilled, restart count {n}", "cpu usage at {n}% for 10m"], ["inventory", "payment", "erp-integration"]),
 "config": (["ConfigError: missing required setting PO_TAX_REGION", "invalid config value for max_batch_size: -{n}"], ["purchase-order", "notification", "inventory"]),
 "auth": ["401 Unauthorized: token expired for user svc-{n}", "authentication failed: invalid token signature"] and (["401 Unauthorized: token expired for user svc-{n}", "authentication failed: invalid token signature"], ["auth", "purchase-order", "payment"]),
 "payment": (["payment gateway declined authorization batch={n}", "charge failed for order PO-{n}: card processor error"], ["payment"]),
 "erp_integ": (["ERP sync failed for batch {n}: schema mismatch", "inventory sync failed: {n} records pending"], ["erp-integration", "inventory"]),
 "network": (["DNS resolution failed for erp.internal", "connection reset by peer", "no route to host 10.0.{n}.4"], ["notification", "erp-integration", "payment"]),
 "api_timeout": (["POST /v1/orders upstream request timed out after {n}ms", "504 Gateway Timeout from erp-integration", "deadline exceeded calling inventory.reserve"], ["purchase-order", "payment", "inventory"]),
}
CAT = {"db_pool": "Database", "db_down": "Database", "constraint": "Database", "memory": "Infrastructure", "config": "Configuration", "auth": "Authentication", "payment": "Integration", "erp_integ": "Integration", "network": "Network", "api_timeout": "API"}
ACT = {"db_pool": "refresh_pool", "db_down": "restart_service", "constraint": "reprocess_transaction", "memory": "restart_service", "config": "restore_config", "auth": "restore_config", "payment": "retry_failed_requests", "erp_integ": "retry_failed_requests", "network": "escalate", "api_timeout": "retry_failed_requests"}
out = []
for pid, (tpl, svcs) in T.items():
    for k in range(6):
        svc = R.choice(svcs); lines = []; n_err = R.randint(3, 7); json_fmt = k % 2 == 1; noisy = k >= 4   # 2 noisy per pattern
        for j in range(n_err):
            ts = f"2026-12-04T10:{10+j:02d}:{R.randint(0,59):02d}Z"; msg = R.choice(tpl).format(n=R.randint(5, 99))
            lines.append(json.dumps(dict(ts=ts, level="ERROR", service=svc, message=msg)) if json_fmt else f"{ts} ERROR {svc} {msg}")
            if j == 0 and not json_fmt and k % 3 == 0: lines += ["Traceback (most recent call last):", '  File "app.py", line 42, in handler']
        lines.append(f"2026-12-04T10:30:00Z INFO notification heartbeat ok")
        if noisy:                                  # decoy: one unrelated error line (minority evidence)
            other = R.choice([p for p in T if p != pid]); lines.append(f"2026-12-04T10:31:00Z ERROR {svc} " + T[other][0][0].format(n=7))
        out.append(dict(id=f"SC-{len(out)+1:03d}", title=f"{CAT[pid]} incident on {svc}", service=svc, description=f"{svc} is failing", logs="\n".join(lines),
                        expected_pattern=pid, expected_category=CAT[pid], expected_actions=[ACT[pid], "request_diagnostics"], fixable=pid != "network", noisy=noisy))
path = pathlib.Path(__file__).resolve().parent.parent / "data" / "scenarios.json"; path.write_text(json.dumps(out, indent=1)); print(f"wrote {len(out)} scenarios to {path}")
