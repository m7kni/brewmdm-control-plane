---
kind: reference
reader: integrator
---

# API: user-enrolment

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/user-enrolment`

Read the enrolment page

Whether the page is open. Saved organisation contact, download offers and profile progress require a currently admitted enrolment session.

- Parameters:
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
- Responses: 200 Success; 400 Bad Request; 405 Method Not Allowed; 503 Service Unavailable.

## `GET /api/v1/user-enrolment/agent-package`

Download the agent package

Authorised only by the enrolment page session of a person who signed in, which is not a console session. Only offered if the persisted agent and console origins match.

- Parameters:
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
- Responses: 200 Success; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 503 Service Unavailable.

## `POST /api/v1/user-enrolment/agent-setup`

Download the agent setup of a signed-in person

Authorised only by the enrolment page session of a person who signed in, which is not a console session. Only offered if the persisted agent and console origins match. One sign-in issues one setup. Its one-use authorisation approves the agent of that person's Mac while their account is active and makes them its custodian.

- Parameters:
    - `Origin` (header, required). Must match the configured origin.
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
- Responses: 200 Success; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 409 Conflict; 503 Service Unavailable.

## `GET /api/v1/user-enrolment/callback`

Complete employee enrolment sign-in

Browser return from the bound identity provider. Requires the portal attempt's state and browser correlation cookie. Returns to the enrolment page and never opens a console session.

- Responses: 303 Success; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed.

## `POST /api/v1/user-enrolment/link-profile`

Download a signed enrolment profile in Safari

Native same-origin form navigation. The invitation bearer is only in the body. A sign-in requirement is checked against the portal session. Successful downloads consume one use and issue a fresh SCEP challenge.

- Parameters:
    - `Origin` (header, required). The configured origin or the literal null for a form sent without a referrer.
    - `Sec-Fetch-Mode` (header, required). Fixed value: `navigate`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
- Request body: `application/x-www-form-urlencoded` with `token` (required).
- Responses: 200 Signed Apple configuration profile; 303 Return to /enrol with a non-secret outcome: sign-in, closed, refused or unavailable; 400 Bad Request.

## `POST /api/v1/user-enrolment/profile`

Download the enrolment profile of a signed-in person

Authorised only by the enrolment page session of a person who signed in, which is not a console session. One sign-in issues one profile; its enrolment belongs to that person.

- Parameters:
    - `Origin` (header, required). Must match the configured origin.
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
- Responses: 200 Success; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 409 Conflict; 503 Service Unavailable.

## `GET /api/v1/user-enrolment/sign-in`

Sign in on the enrolment page

Redirects to the bound identity provider with the enrolment callback on this origin.

- Responses: 303 Browser redirect; 400 Closed failure; 405 Method Not Allowed; 429 Closed failure.

## `POST /api/v1/user-enrolment/sign-out`

Sign out of the enrolment page

Authorised only by the enrolment page session of a person who signed in, which is not a console session.

- Parameters:
    - `Origin` (header, required). Must match the configured origin.
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
- Responses: 204 Success; 400 Bad Request; 405 Method Not Allowed; 503 Service Unavailable.
