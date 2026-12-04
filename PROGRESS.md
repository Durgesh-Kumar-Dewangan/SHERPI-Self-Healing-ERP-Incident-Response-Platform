# Progress
## Done (backend, Phases 2-9)
- FastAPI app, 13 SQLAlchemy tables (JSONB on PostgreSQL), structured request logging, health check
- Incident intake, log parsing (text, JSON, stack traces), severity rules with stored reasons
- Classification, root cause analysis with documented confidence formula, grounding check on LLM text
- Knowledge base with versions and keyword search; evidence linking
- Planner, risk classes, approvals with separation of duties, idempotent executor, retries, rollback, verification
- Ollama + OpenAI-compatible/Anthropic/Gemini adapters, encrypted key storage, fallback routing
- JSON/CSV/PDF reports, stats, 60 synthetic scenarios, evaluation, 24 API tests + 2 evaluation tests
## Not done yet
- Alembic migrations (tables created with create_all)
- Users/roles tables (tokens come from environment for now), service registry/dependency tables (static dict + simulator)
- Semantic search (sentence-transformers/FAISS), OpenTelemetry
- Frontend in React/Vite/TypeScript wired to this API (Phase 10); a static HTML prototype exists
- Frontend integration tests, real Ollama run (tests mock the provider layer)
