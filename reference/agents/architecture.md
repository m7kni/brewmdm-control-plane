# Architecture notes

Code pointers for a change that crosses a process, protocol or storage boundary. The published
[system overview](../../docs/guide/architecture/system-overview.md) and
[data flow](../../docs/guide/architecture/data-flow.md) pages explain the parts.
[Persistence and code generation](persistence-and-generation.md) and
[data model and migrations](data-model.md) cover storage.

## Overview

- Start here when a change crosses a process, protocol or storage boundary.
- Follow the source pointers for the full contract and the live route composition.

## System overview

- Start at `runServer` in `cmd/brewmdmd/main.go` to see what the executable actually wires.
- A handler defined in a package is not evidence that the server mounts it.
- `internal/httpapi` composes the routes.
- Use route registration to find the entry point, the running service's `/api/v1/openapi.json` for the published API contract and the relevant route inventory when changing which callers can reach a handler.
- Follow service composition in `cmd/brewmdmd` for the supervised workers rather than assuming every package runs its own loop.
- For an administrative change, trace from `web/src/features/` through the client (starting at `web/src/admin-api.ts`) to the server handler that grants authority.

## Data flow

- Trace it through `internal/httpapi/owner_wave2_routes.go`, `internal/policy` and `internal/audit`. Other routes can grant different capabilities; do not infer their authority from this browser example.
- The agent handlers in `internal/httpapi/agent_wave2_routes.go` are the entry points for these paths.
