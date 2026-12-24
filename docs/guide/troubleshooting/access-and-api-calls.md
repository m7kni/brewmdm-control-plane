---
kind: guide
reader: operator
---

# Access and API calls

## The API reference is missing or returns HTML

Open `/api/v1/openapi.json` on the same origin as your BrewMDM console. Use the
[console origin, not a separate device or asset origin](../self-hosting/network-and-tls.md#hostnames).
If the console sits behind an access proxy, use your normal approved way through
it. A redirect to sign-in or an HTML page, even with a successful status, is
not the API document. Check for a JSON object with `openapi` and `paths` fields
before importing the response into an API tool.

Under `paths`, look for both the path and its HTTP method. If either is missing,
check the server version and configuration before copying an example from another
installation. Fetch the document again after an upgrade or configuration change.
A listed operation tells you how to call it, not whether your credential is
allowed to do so.

## A browser API call returns a bare 400 or 401

Use the OpenAPI contract for the deployed revision. Check the request framing for that exact method and route before assuming the server is down. In particular, the enrolment claim list rejects a `Content-Type` header, and a mutation's idempotency rules do not automatically carry over to other calls. For signed-in browser requests, check the session and its paired CSRF proof, including on Owner reads. Do not paste request headers or cookies into an incident report.

## A bearer request is refused

Check the method and path against the [agent credential grant](../../agent-credentials.md#check-a-route).
For a read-only token, check its scopes instead. Remove any browser headers
added by the client. If an access proxy sets a cookie, check
`apiTokens.ignoredProxyCookies` in the [operator guide](../../operator-guide.md).
Confirm that the credential is active and the issuer still has authority.
A revoked credential cannot be restored by signing in again.

## Organisation sign-in fails, or access is lost

People sign in through the configured identity provider. If you lose access to your account, recover it at the provider. See [First Owner sign-in](../../runbooks/first-owner-bootstrap.md) for Owner access and recovery guidance.

## The session ended, or an action asks for confirmation

Read the console's reason at sign-in. Inactivity and maximum session age are different, and once the browser's cookies lapse the console may only say that the session timed out. A fresh-authentication prompt for a sensitive action is separate from a session ending. See [signed-in sessions and provider confirmation](../../local-control-plane.md#signed-in-sessions-and-provider-confirmation).
