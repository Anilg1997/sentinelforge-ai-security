# Local vulnerable lab

This folder is reserved for deliberately vulnerable practice targets (OWASP Juice Shop, VAmPI,
vulnerable RAG and MCP demos). They are not started by default.

Rules for any lab service:

- Bind to `127.0.0.1` only.
- Use a separate Compose profile. Never start together with normal services.
- Never expose a lab service to a public network.
- Only test targets that you own or that you are explicitly authorized to test.

Status: planned for a later milestone. Current practice targets are local instances of the
owner's own repositories. See [docs/practice-targets.md](../docs/practice-targets.md).
