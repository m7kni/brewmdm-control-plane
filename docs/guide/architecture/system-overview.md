---
kind: explanation
reader: operator
---

# System overview

`cmd/brewmdmd` is the control-plane server. It composes the console, APIs and
background services in one Go process. PostgreSQL holds durable state, so work
such as delivery can outlast the request and process that created it.

![BrewMDM control plane system overview. Everything on the server runs in one Go process, brewmdmd. A browser calls the HTTP router on /api/v1, Mac and Linux agents on /agent/v1 and Apple devices on /mdm/v1. The router serves the embedded console and calls the domain services, which store their data in PostgreSQL. Background workers also call the domain services, send notifications to recipients and ask the Apple push service to wake a device. The push only wakes the device; it carries no command. The process also exports OpenTelemetry data.](../../assets/diagrams/system-overview.svg)

## Entry point

Startup prepares the database and assembles the router before
supervising the HTTP server and background services. The separately deployed
inbound email Worker lives under `workers/email-inbound/`; it is not the Go
server's outbound delivery loop.

## HTTP and authority

Start with the caller: the console
and administrative clients use `/api/v1`; the endpoint agent uses `/agent/v1`;
Apple devices check in and fetch commands under `/mdm/v1`. These prefixes do
not all confer the same authority:

- Administrative handlers resolve browser sessions and, where registered,
  accept scoped API tokens or an [agent credential](../../agent-credentials.md)
  that delegates Owner authority. Device enrolment uses a separate identity.
- Enrolled endpoint handlers use device-bound session authority. Enrolment
  and authentication have their own admission handlers.
- Apple MDM check-in and connect verify signed messages against MDM identity,
  not a browser session or an endpoint agent session.

For an enrolled agent, a new authentication challenge replaces any pending
challenge for the same device key. A replaced challenge cannot open a session,
but its rejection does not count as a failed proof. Failed session proofs have
a bounded failure budget. When it is spent, another failed proof is refused with
429, but the agent can still request a fresh challenge and open a session with
a valid proof. Neither a fresh challenge nor a successful proof clears the
recorded failures. See the [agent API](../../api/reference/agent.md) for the routes.

`internal/authz` owns built-in roles and capability decisions. The console may
hide a control, but the handler and service must still enforce authority.

## Background work

The maintenance scheduler in `internal/maintenance` decides when periodic
work is due; the domain that owns the state still decides what can change.
The outbox drainer handles work already committed by a domain. See
[Data flow](data-flow.md) for how a transaction hands work to that drainer.

## Console

The React application in `web/` builds to `internal/webui/dist`. The release
binary embeds it with the `console_bundle` build tag. A server without a usable
bundle refuses to start. `internal/webui` owns browser-page fallback and keeps
reserved API and protocol paths out of it: an unknown API path must not be
answered with the console shell.
