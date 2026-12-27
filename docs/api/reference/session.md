---
kind: reference
reader: integrator
---

# API: session

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/session`

Read the current browser session without extending it

- Parameters:
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Omit this header for the ordinary session view without protected relay writer eligibility. If supplied, it must match the CSRF cookie in a well-formed browser cookie pair, or the request returns 401.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 503 Service Unavailable.

## `POST /api/v1/session/logout`

Revoke the current browser session

- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header, required). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required). Must exactly match the paired CSRF cookie
- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 503 Service Unavailable.

## `POST /api/v1/session/refresh`

Refresh the current browser session idle expiry

- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header, required). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required). Must exactly match the paired CSRF cookie
- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 503 Service Unavailable.

## `GET /api/v1/session/step-up`

How the current general session steps up in place, and while its proof is inside the step-up window, when that window closes. The window length is the browser authentication fresh-authentication lifetime.

- Parameters:
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required). Must exactly match the paired CSRF cookie
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 503 Service Unavailable.

## `POST /api/v1/session/step-up/end`

End the current session's elevated mode now, so the next step-up action asks again. The session stays signed in; cookies and lifetimes are unchanged. Ending an open window appends one session.elevation.ended audit event naming the user and the session.

- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header, required). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required). Must exactly match the paired CSRF cookie
- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 503 Service Unavailable.

## `POST /api/v1/session/step-up/identity-provider/cancel`

Cancel this session's identity-provider confirmation attempt. Existing elevated access is unchanged and a completed confirmation is not undone. A failure is not confirmation that cancellation succeeded.

- Parameters:
    - `Origin` (header, required). Must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `attemptRef` (required).
- Responses: 200 Success; 400 Closed failure; 401 Closed failure; 403 Closed failure; 404 Closed failure; 405 Method not allowed; 503 Closed failure.

## `POST /api/v1/session/step-up/identity-provider/start`

Start in-place confirmation with the identity provider for a signed-in SSO session. The browser opens the authorization URL in a separate window; the callback confirms the existing session rather than minting another.

- Parameters:
    - `Origin` (header, required). Must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `returnNonce`.
- Responses: 200 Success; 400 Closed failure; 401 Closed failure; 403 Closed failure; 405 Method not allowed; 429 Closed failure; 503 Closed failure.
