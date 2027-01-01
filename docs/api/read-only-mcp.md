---
kind: guide
reader: integrator
---

# Read-only MCP

A Model Context Protocol (MCP) client can read a bounded view of BrewMDM. The
server exposes only the masked reads listed below. It cannot change policy,
run a command, manage tokens or choose another API operation. Give each client
its own token with only the reads it needs.

## Mint a token

In the console, open **Settings → People and roles → API tokens → New read-only API token**. Choose
only the scopes the client needs, set an expiry and select **Mint API token**.
If prompted, confirm with the identity provider. Copy the token to the client's
secret store before closing the one-time disclosure. The console offers only
scopes the issuer can delegate. A read stops working if the issuer loses the
matching permission, even if the token has not expired. Use **Revoke** in the
same settings page when the client no longer needs access.

| Scope | Tools |
| --- | --- |
| `fleet:read` | `list_devices`, `get_device`, `list_package_rollups` |
| `vulnerabilities:read` | `list_package_vulnerabilities` |
| `policy:read` | `get_effective_policy` |

An Owner or Admin can instead issue an
[API token with selected actions](../guide/identity/console-access.md#issue-an-api-token-with-selected-actions).
Choose only the matching read actions for an MCP client. Supported tools use the
same device scope as the matching REST read. `list_package_rollups` requires a
legacy read-only token; the selected `fleet:read` action does not include it.
Policy reads still require fleet-wide scope. An agent credential or a
fleet-configuration token does not work here.

## Connect a client

1. Add a remote MCP server using the **Streamable HTTP** transport. Set the
   server URL to your console's HTTPS base URL with `/api/v1/mcp` appended.
2. Configure the client to supply `Authorization: Bearer <API token>`
   from its secret store on every request. Choose a client that supports custom
   bearer headers. Do not put the token in the URL or send a console cookie.
3. Connect, then use the client's tool list to see the available tools and their
   argument schemas. To try a bounded read with `fleet:read`, call `list_devices`.

The endpoint uses JSON responses, not a persistent connection or an SSE stream.
It does not start an OAuth flow or issue an MCP session identifier. Each
`tools/list` shows only tools allowed by the presented token and the issuer's
current authority. A call without the required read grant does not read fleet
or policy data. A permitted call has the same masked response and rate limit
as the corresponding REST read. A `429` response tells the client when to try
again through `Retry-After`.
