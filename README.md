# SentinelForge AI Security

AI-Powered Cybersecurity Platform for Web Application Security, API Security, OSINT, ML, RAG and Autonomous Security Agents.

## Status (reviewed 26 December 2026)

- **Frontend** (Angular): builds cleanly with no template warnings; unit tests pass (1 success).
- **Backend** (Spring Boot): unit tests pass for `JwtAnalyzerTest` and `SystemControllerTest`.
- **ML service** (Python): pytest passes (5 tests).
- **Integration tests**: `ApiFlowIntegrationTest` requires a live PostgreSQL and did not run in this environment.
- **Committed**: `bc55a52` on `main`, pushed to origin.

## Tech stack

- Frontend: Angular, TypeScript
- Backend: Java, Spring Boot
- ML: Python, FastAPI, pytest

## How to run (local)

1. Backend: `cd backend` (or module) and run tests with Maven.
2. Frontend: `cd frontend && npm ci && npm run build`.
3. ML: `cd ml-service && python -m pytest`.

## Pending / Known limitations

- Vulnerability knowledge RAG with citations: not started.
- Prompt-injection and indirect-injection test suite: not started.
- MCP security tests: not started.
- Authorized tool integrations: not started.
- Agent evaluation harness: not started.
- Security dashboard redesign: not started.
- Kubernetes/Terraform deployment: not started.
- Full-stack end-to-end verification requires PostgreSQL.

## License

See repository for license details.
